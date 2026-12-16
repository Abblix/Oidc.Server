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

	// RFC 6749 section 5.2: a token request without the required code parameter is invalid_request.
	[Fact]
	public async Task AuthorizeAsync_MissingCode_ReturnsInvalidRequest()
	{
		var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, new TokenRequest(), new ClientInfo("client1"), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	// RFC 6749 section 5.2 lists a code issued to another client under invalid_grant; unauthorized_client is
	// for a client barred from the grant type.
	[Fact]
	public async Task AuthorizeAsync_CodeIssuedToAnotherClient_ReturnsInvalidGrant()
	{
		var authenticationTime = DateTimeOffset.Parse(
			"2026-06-11T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
		var tokenRequest = new TokenRequest { Code = "abc" };
		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(TestTenant.Matched, tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", authenticationTime, "ip"),
					Context: new AuthorizationContext("original-client", [Scopes.OpenId], null)));

		var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, new ClientInfo("another-client"), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Theory]
	[InlineData(CodeChallengeMethods.S256, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")]
	[InlineData(CodeChallengeMethods.Plain, PlainVerifier, PlainVerifier)]
	public async Task PkceSuccessfulChallengeTest(string codeChallengeMethod, string codeChallenge, string codeVerifier)
	{
		var result = await PkceTest(codeChallengeMethod, codeChallenge, codeVerifier);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.NotNull(grant);
	}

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
			.Setup(s => s.AuthorizeByCodeAsync(TestTenant.Matched, tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", TimeProvider.System.GetUtcNow(), "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)));

		var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	// OAuth 2.1 section 4.1.1: "code-verifier = 43*128unreserved". Outside it the request is malformed
	// (section 3.2.4); RFC 7636 section 4.6 keeps invalid_grant for a well-formed mismatch or a missing one.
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

	[Fact]
	public async Task AuthorizeAsync_NoCodeChallengeAndNoVerifier_Succeeds()
	{
		var clientInfo = new ClientInfo("client1");
		var tokenRequest = new TokenRequest { Code = "abc" };

		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(TestTenant.Matched, tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", TimeProvider.System.GetUtcNow(), "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)));

		var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.NotNull(grant);
	}

	// RFC 6749 section 4.1.3: redirect_uri must be "identical", so a loopback port that RFC 8252 section 7.3
	// allowed at authorization, a path case or an RFC 3986 equivalent spelling all fail.
	[Theory]
	[InlineData("https://client.example.com/callback2", "https://client.example.com/callback1")]
	[InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.1:51005/oauth2redirect")]
	[InlineData("https://client.example.com/callback", "https://client.example.com/Callback")]
	[InlineData("https://client.example.com/callback", "https://CLIENT.example.com/callback")]
	[InlineData("https://client.example.com/callback", "https://client.example.com:443/callback")]
	[InlineData("https://client.example.com/~user", "https://client.example.com/%7Euser")]
	[InlineData(null, "https://client.example.com/callback")]
	public async Task ARedirectUriOtherThanTheAuthorizationRequests_ReturnsInvalidGrant(
		string? authorizedRedirectUri,
		string? requestedRedirectUri)
	{
		foreach (var (pkce, namedNone) in new[] { (false, false), (true, false), (false, true), (true, true) })
		{
			var result = await RedeemWithRedirectUri(authorizedRedirectUri, requestedRedirectUri, pkce, namedNone);

			Assert.True(result.TryGetFailure(out var error));
			Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
		}
	}

	// RFC 6749 section 4.1.3, kept by OAuth 2.1 section 10.2 without PKCE: redirect_uri is "REQUIRED" if the
	// authorization request named it, and missing it is invalid_request (OAuth 2.1 section 3.2.4).
	[Fact]
	public async Task ACodeWithoutPkce_ItsAuthorizationRequestNamingTheRedirectUri_RequiresIt()
	{
		var result = await RedeemWithRedirectUri("https://client.example.com/callback", null);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	// OAuth 2.1 sections 4.1.3 and 10.2: with PKCE the token request carries no redirect_uri, and RFC 6749
	// section 4.1.3 asks for none where the authorization request named none.
	[Theory]
	[InlineData(true, false)]
	[InlineData(true, true)]
	[InlineData(false, true)]
	public async Task ACodeWithPkceOrIssuedToARequestNamingNoRedirectUri_IsRedeemedWithoutIt(bool pkce, bool namedNone)
	{
		var result = await RedeemWithRedirectUri("https://client.example.com/callback", null, pkce, namedNone);

		Assert.True(result.TryGetSuccess(out _));
	}

	// OAuth 2.1 section 10.2: a server serving OAuth 2.0 clients "MUST allow clients to send the redirect_uri
	// parameter in the token request".
	[Theory]
	[InlineData(false, false)]
	[InlineData(true, false)]
	[InlineData(false, true)]
	[InlineData(true, true)]
	public async Task TheRedirectUriTheCodeWasIssuedAt_RedeemsAnyCode(bool pkce, bool namedNone)
	{
		const string uri = "https://client.example.com/callback";

		var result = await RedeemWithRedirectUri(uri, uri, pkce, namedNone);

		Assert.True(result.TryGetSuccess(out _));
	}

	// No authorization request this server serves stores a code without a redirect URI.
	[Fact]
	public async Task ACodeWithoutARedirectUri_IsRedeemedWithoutOne()
	{
		var result = await RedeemWithRedirectUri(null, null);

		Assert.True(result.TryGetSuccess(out _));
	}

	private async Task<Result<AuthorizedGrant, OidcError>> RedeemWithRedirectUri(
		string? authorizedRedirectUri,
		string? requestedRedirectUri,
		bool pkce = false,
		bool namedNone = false)
	{
		var clientInfo = new ClientInfo("client1");
		var tokenRequest = new TokenRequest
		{
			Code = "abc",
			RedirectUri = requestedRedirectUri is null ? null : new Uri(requestedRedirectUri),
			CodeVerifier = pkce ? "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" : null,
		};

		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(TestTenant.Matched, tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", TimeProvider.System.GetUtcNow(), "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)
					{
						RedirectUri = authorizedRedirectUri is null ? null : new Uri(authorizedRedirectUri),
						ClientNamedNoRedirectUri = namedNone,
						CodeChallenge = pkce ? "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" : null,
						CodeChallengeMethod = pkce ? CodeChallengeMethods.S256 : null,
					}));

		return await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
	}

	// A plain verifier, and so a plain challenge, of the syntax OAuth 2.1 section 4.1.1 gives both.
	private const string PlainVerifier = "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJ";

	private async Task<Result<AuthorizedGrant, OidcError>> PkceTest(string codeChallengeMethod, string codeChallenge, string? codeVerifier)
	{
		var clientInfo = new ClientInfo("client1");
		var tokenRequest = new TokenRequest { Code = "abc", CodeVerifier = codeVerifier };

		_authCodeService
			.Setup(s => s.AuthorizeByCodeAsync(TestTenant.Matched, tokenRequest.Code))
			.ReturnsAsync(
				new AuthorizedGrant(
					new AuthSession("123", "session1", TimeProvider.System.GetUtcNow(), "ip"),
					Context: new AuthorizationContext(clientInfo.ClientId, [Scopes.OpenId], null)
					{
						CodeChallenge = codeChallenge,
						CodeChallengeMethod = codeChallengeMethod,
					}));

		var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
		return result;
	}
}
