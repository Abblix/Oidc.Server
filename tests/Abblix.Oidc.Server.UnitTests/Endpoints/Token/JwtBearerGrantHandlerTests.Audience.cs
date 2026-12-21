// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class JwtBearerGrantHandlerTests
{
	// RFC 10070 section 4, case A: "an authorization server MAY be identified by either its issuer identifier
	// or its token endpoint URL". The URL as the request reached it carries the caller's host, so it is refused.
	[Theory]
	[InlineData(true, nameof(TokenEndpointUri), true)]
	[InlineData(true, nameof(TenantIssuer), true)]
	[InlineData(true, nameof(RequestTokenEndpointUri), false)]
	[InlineData(true, nameof(ApplicationUri), false)]
	[InlineData(false, nameof(TokenEndpointUri), true)]
	[InlineData(false, nameof(TenantIssuer), true)]
	[InlineData(false, nameof(RequestTokenEndpointUri), false)]
	[InlineData(false, nameof(ApplicationUri), false)]
	public async Task AnAudienceNamingThisServer_IsAcceptedAsThePolicyAllows(bool strict, string named, bool accepted)
	{
		var validateAudience = await AudienceCheckAsync(strict);

		var audience = named switch
		{
			nameof(TokenEndpointUri) => TokenEndpointUri,
			nameof(TenantIssuer) => TenantIssuer,
			nameof(RequestTokenEndpointUri) => RequestTokenEndpointUri,
			nameof(ApplicationUri) => ApplicationUri,
			_ => throw new ArgumentOutOfRangeException(nameof(named), named, null),
		};

		Assert.Equal(accepted, await validateAudience([audience]));
		Assert.Equal(accepted, await validateAudience(["https://another-server.example.com", audience]));
	}

	// RFC 10070 section 4: "applications MUST compare the audience values using the Simple String Comparison
	// method defined in Section 6.2.1 of [RFC3986]"
	[Theory]
	[MemberData(nameof(ThisServerSpelledOtherwise))]
	public async Task AnAudienceSpellingThisServerOtherwise_IsRefused(string audience)
	{
		foreach (var strict in new[] { true, false })
		{
			var validateAudience = await AudienceCheckAsync(strict);
			Assert.False(await validateAudience([audience]), $"accepted with strict={strict}");
		}
	}

	public static TheoryData<string> ThisServerSpelledOtherwise() =>
	[
		"https://AUTH.example.com/token",
		TokenEndpointUri + "/",
		"https://auth.example.com:443/token",
		TenantIssuer + "/",
	];

	// The token endpoint is accepted on the issuer's authority as written and as discovery publishes it,
	// normalized; the issuer itself only as written.
	[Theory]
	[InlineData("https://issuer.example.com/token", true)]
	[InlineData("https://ISSUER.example.com:443/token", true)]
	[InlineData(IssuerWithItsDefaultPort, true)]
	[InlineData("https://issuer.example.com:443/token", false)]
	[InlineData("https://issuer.example.com", false)]
	public async Task AnIssuerWrittenWithItsDefaultPort_IsNamedEitherWayItIsWritten(string audience, bool accepted)
	{
		var tenant = new TestIssuer { Issuer = new Uri(IssuerWithItsDefaultPort) }.ToTenant();
		var validateAudience = await AudienceCheckAsync(strict: true, tenant: tenant);

		Assert.Equal(accepted, await validateAudience([audience]));
	}

	private const string IssuerWithItsDefaultPort = "https://ISSUER.example.com:443";

	// Without a service provider the token endpoint cannot be resolved, so only the issuer names this server.
	[Fact]
	public async Task WithoutAServiceProvider_OnlyTheIssuerNamesThisServer()
	{
		var validateAudience = await AudienceCheckAsync(strict: true, resolveEndpoints: false);

		Assert.True(await validateAudience([TenantIssuer]));
		Assert.False(await validateAudience([TokenEndpointUri]));
	}

	// The token endpoint on the issuer's authority, and as the request names it, on a host and port of the caller's
	private const string TokenEndpointUri = "https://auth.example.com/token";
	private const string RequestTokenEndpointUri = "https://authorization-server.example.com:8443/token";
	private const string ApplicationUri = "https://authorization-server.example.com:8443";
	private static string TenantIssuer => SingleIssuer.Tenant.Issuer.OriginalString;

	private static async Task<ValidationParameters.ValidateAudienceDelegate> AudienceCheckAsync(
		bool strict, bool resolveEndpoints = true, TenantDefinition? tenant = null)
	{
		var (handler, mocks) = CreateHandler(
			tokenEndpoint: RequestTokenEndpointUri,
			applicationUri: ApplicationUri,
			strictAudienceValidation: strict,
			resolveEndpoints: resolveEndpoints);
		ValidationParameters? captured = null;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.Callback(new Action<string, ValidationParameters>((_, p) => captured = p))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));

		await handler.AuthorizeAsync(
			tenant ?? SingleIssuer.Tenant,
			new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion },
			new ClientInfo(ClientId),
Mock.Of<IClientInfoProvider>(), 			TestContext.Current.CancellationToken);

		return captured!.ValidateAudience!;
	}
}
