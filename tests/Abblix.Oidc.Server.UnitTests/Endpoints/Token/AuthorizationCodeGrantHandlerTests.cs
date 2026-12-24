// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;

using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;

using Moq;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class AuthorizationCodeGrantHandlerTests
{
	private readonly Mock<IAuthorizationCodeService> _authCodeService;
	private readonly AuthorizationCodeGrantHandler _handler;

	public AuthorizationCodeGrantHandlerTests()
	{
		_authCodeService = new Mock<IAuthorizationCodeService>(MockBehavior.Strict);

		_handler = new AuthorizationCodeGrantHandler(
			_authCodeService.Object);
	}

	/// <summary>
	/// RFC 6749 §5.2: a token request without the required code parameter is the caller's protocol
	/// error and yields invalid_request - previously it threw and surfaced as HTTP 500.
	/// </summary>
	[Fact]
	public async Task AuthorizeAsync_MissingCode_ReturnsInvalidRequest()
	{
		var result = await _handler.AuthorizeAsync(new TokenRequest(), new ClientInfo("client1"), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	/// <summary>
	/// RFC 6749 §5.2 lists a code issued to another client explicitly under invalid_grant -
	/// previously this case was reported as unauthorized_client, which describes a client barred
	/// from the grant type itself.
	/// </summary>
	[Fact]
	public async Task AuthorizeAsync_CodeIssuedToAnotherClient_ReturnsInvalidGrant()
	{
		var authenticationTime = DateTimeOffset.Parse(
			"2026-06-11T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
		var tokenRequest = new TokenRequest { Code = "abc" };
		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", authenticationTime, "ip"),
					Context: new AuthorizationContext("original-client", [Scopes.OpenId], null)));

		var result = await _handler.AuthorizeAsync(tokenRequest, new ClientInfo("another-client"), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	/// <summary>
	/// Verifies that PKCE (Proof Key for Code Exchange) validation succeeds
	/// when the code verifier correctly matches the code challenge using both S256 and Plain methods.
	/// Tests RFC 7636 PKCE flow for OAuth 2.0 public clients.
	/// </summary>
	[Theory]
	[InlineData(CodeChallengeMethods.S256, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")]
	[InlineData(CodeChallengeMethods.Plain, PlainVerifier, PlainVerifier)]
	public async Task PkceSuccessfulChallengeTest(string codeChallengeMethod, string codeChallenge, string codeVerifier)
	{
		var result = await PkceTest(codeChallengeMethod, codeChallenge, codeVerifier);

		// assert
		Assert.True(result.TryGetSuccess(out var grant));
		Assert.NotNull(grant);
	}

	/// <summary>
	/// Verifies that PKCE validation fails and returns InvalidGrant error
	/// when the code verifier doesn't match the code challenge or is missing.
	/// This prevents authorization code interception attacks per RFC 7636.
	/// </summary>
	[Theory]
	[InlineData(CodeChallengeMethods.S256, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", PlainVerifier)]
	[InlineData(CodeChallengeMethods.S256, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", null)]
	[InlineData(CodeChallengeMethods.Plain, PlainVerifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")]
	[InlineData(CodeChallengeMethods.Plain, PlainVerifier, null)]
	// RFC 7636 section 4.6: the plain verifier is compared byte for byte, so a case flip must fail.
	[InlineData(CodeChallengeMethods.Plain, PlainVerifier, "QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghj")]
	public async Task PkceFailureChallengeTest(string codeChallengeMethod, string codeChallenge, string? codeVerifier)
	{
		var result = await PkceTest(codeChallengeMethod, codeChallenge, codeVerifier);

		// assert
		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	// OAuth 2.1 (draft-ietf-oauth-v2-1-17) sections 4.1.3 and 3.2.4: a code_verifier with no code_challenge sent
	// is invalid_request; RFC 9700 section 2.1.1 reads it as a PKCE downgrade.
	[Fact]
	public async Task AuthorizeAsync_CodeVerifierWithoutCodeChallenge_ReturnsInvalidRequest()
	{
		var clientInfo = new ClientInfo("client1");
		var tokenRequest = new TokenRequest { Code = "abc", CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" };

		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", DateTimeOffset.UtcNow, "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)));

		var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	// OAuth 2.1 section 4.1.1: "code-verifier = 43*128unreserved". Outside it the request is malformed
	// (section 3.2.4); RFC 7636 section 4.6 keeps invalid_grant for a well-formed mismatch.
	[Theory]
	[InlineData("abc")]
	[InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX")]
	[InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk=")]
	[InlineData("dBjftJeZ4CVP+mB92K27uhbUJU1p1r/wW1gFWFOEjXk")]
	public async Task AMalformedCodeVerifier_ReturnsInvalidRequest(string codeVerifier)
	{
		var result = await PkceTest(CodeChallengeMethods.S256, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", codeVerifier);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	/// <summary>
	/// A code issued without a code_challenge and redeemed without a code_verifier is the ordinary
	/// non-PKCE flow and must still succeed - the downgrade guard only fires when a verifier is present.
	/// </summary>
	[Fact]
	public async Task AuthorizeAsync_NoCodeChallengeAndNoVerifier_Succeeds()
	{
		var clientInfo = new ClientInfo("client1");
		var tokenRequest = new TokenRequest { Code = "abc" };

		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", DateTimeOffset.UtcNow, "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)));

		var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.NotNull(grant);
	}

	// A plain verifier, and so a plain challenge, of the syntax OAuth 2.1 section 4.1.1 gives both.
	private const string PlainVerifier = "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJ";

	// The syntax is asked before the values are compared, so a match does not redeem the code.
	[Fact]
	public async Task AMalformedCodeVerifierMatchingItsChallenge_ReturnsInvalidRequest()
	{
		var result = await PkceTest(CodeChallengeMethods.Plain, "qwerty", "qwerty");

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	private async Task<Result<AuthorizedGrant, OidcError>> PkceTest(string codeChallengeMethod, string codeChallenge, string? codeVerifier)
	{
		// arrange
		var clientInfo = new ClientInfo("client1");
		var tokenRequest = new TokenRequest { Code = "abc", CodeVerifier = codeVerifier };

		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", DateTimeOffset.UtcNow, "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)
					{
						CodeChallenge = codeChallenge,
						CodeChallengeMethod = codeChallengeMethod,
					}));

		// act
		var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);
		return result;
	}
}
