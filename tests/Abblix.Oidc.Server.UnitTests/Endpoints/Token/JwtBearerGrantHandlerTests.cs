// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Validation;
using System;
using System.Linq;
using System.Threading;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class JwtBearerGrantHandlerTests
{
	private const string ClientId = "trusted_client_123";
	private const string Subject = "user@example.com";
	private const string Issuer = "https://trusted-idp.example.com";
	private const string Assertion = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...";

	[Fact]
	public async Task ValidRequest_WithValidJwt_ShouldReturnGrant()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = ["api.read", "api.write"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.NotNull(grant);
		Assert.Equal(Subject, grant.AuthSession.Subject);
		Assert.Equal(Issuer, grant.AuthSession.IdentityProvider);
		Assert.Equal(ClientId, grant.Context.ClientId);
		Assert.Equal(tokenRequest.Scope, grant.Context.Scope);
	}

	[Fact]
	public async Task Request_WithoutAssertion_ShouldReturnInvalidRequest()
	{
		var (handler, _) = CreateHandler();
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = null,
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	[Fact]
	public async Task Request_WithEmptyAssertion_ShouldReturnInvalidRequest()
	{
		var (handler, _) = CreateHandler();
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = "",
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	[Fact]
	public async Task Request_WithWhitespaceAssertion_ShouldReturnInvalidRequest()
	{
		var (handler, _) = CreateHandler();
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = "   ",
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
	}

	[Fact]
	public async Task Request_WithInvalidJwt_ShouldReturnInvalidGrant()
	{
		var (handler, mocks) = CreateHandler();
		SetupInvalidJwtValidation(mocks.JwtValidator);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	// RFC 7523 section 3: the assertion must carry a sub claim.
	[Fact]
	public async Task Request_WithJwtMissingSubject_ShouldReturnInvalidGrant()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		jwt.Payload.Subject = null;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Fact]
	public async Task Request_WithJwtEmptySubject_ShouldReturnInvalidGrant()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		jwt.Payload.Subject = "";
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Fact]
	public async Task ValidRequest_ShouldRecordIssuerInAuthSession()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(Issuer, grant.AuthSession.IdentityProvider);
	}

	[Fact]
	public async Task ValidRequest_WithNoIssuer_ShouldUseUnknownAsIdentityProvider()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		jwt.Payload.Issuer = null;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal("unknown", grant.AuthSession.IdentityProvider);
	}

	[Fact]
	public async Task ValidRequest_WithScope_ShouldIncludeScopeInContext()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var requestedScopes = new[] { TestConstants.DefaultScope, Scopes.Profile, Scopes.Email };
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = requestedScopes
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(requestedScopes, grant.Context.Scope);
	}

	// RFC 8707: in this direct grant the token request is the authorization, so a requested resource is the
	// audience.
	[Fact]
	public async Task ValidRequest_WithResources_ShouldSeedResourcesInContext()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var resources = new[] { new Uri("https://api.example.com/orders") };
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Resources = resources
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(resources, grant.Context.Resources);
	}

	[Fact]
	public async Task ValidRequest_WithoutScope_ShouldReturnGrantWithNullScope()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = null!
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Null(grant.Context.Scope);
	}

	[Fact]
	public async Task MultipleRequests_ShouldGenerateUniqueSessionIds()
	{
		var callCount = 0;
		var (handler, mocks) = CreateHandler(() => $"session_{++callCount}");
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result1 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
		var result2 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result1.TryGetSuccess(out var grant1));
		Assert.True(result2.TryGetSuccess(out var grant2));
		Assert.Equal("session_1", grant1.AuthSession.SessionId);
		Assert.Equal("session_2", grant2.AuthSession.SessionId);
		Assert.NotEqual(grant1.AuthSession.SessionId, grant2.AuthSession.SessionId);
	}

	[Fact]
	public async Task AuthSession_ShouldUseProvidedAuthenticationTime()
	{
		var fixedTime = new DateTimeOffset(2024, 11, 20, 15, 30, 0, TimeSpan.Zero);
		var (handler, mocks) = CreateHandler(fixedTime: fixedTime);
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(fixedTime, grant.AuthSession.AuthenticationTime);
	}

	[Fact]
	public async Task JwtValidation_ShouldUseCorrectValidationOptions()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		ValidationParameters? capturedParams = null;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.Callback(new Action<string, ValidationParameters>((_, p) => capturedParams = p))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt));
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.NotNull(capturedParams);
		Assert.True(capturedParams.Options.HasFlag(ValidationOptions.ValidateLifetime));
		Assert.True(capturedParams.Options.HasFlag(ValidationOptions.ValidateIssuer));
		Assert.True(capturedParams.Options.HasFlag(ValidationOptions.ValidateAudience));
	}

	[Fact]
	public async Task JwtValidation_AsksTheIssuersTrustAtTheServingTenant()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		ValidationParameters? capturedParams = null;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.Callback(new Action<string, ValidationParameters>((_, p) => capturedParams = p))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt));
		mocks.IssuerProvider.Setup(p => p.IsTrustedIssuerAsync(TestTenant.Matched, Issuer)).ReturnsAsync(true);
		mocks.IssuerProvider
			.Setup(p => p.GetSigningKeysAsync(TestTenant.Matched, Issuer))
			.Returns(AsyncEnumerable.Empty<JsonWebKey>());
		var tokenRequest = new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion };

		await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
		var parameters = capturedParams.NotNull(nameof(capturedParams));

		Assert.True(await parameters.ValidateIssuer.NotNull(nameof(parameters.ValidateIssuer))(Issuer));
		Assert.Empty(await parameters.ResolveIssuerSigningKeys
			.NotNull(nameof(parameters.ResolveIssuerSigningKeys))(Issuer)
			.ToArrayAsync(TestContext.Current.CancellationToken));
		mocks.IssuerProvider.Verify(p => p.IsTrustedIssuerAsync(TestTenant.Matched, Issuer), Times.Once);
		mocks.IssuerProvider.Verify(p => p.GetSigningKeysAsync(TestTenant.Matched, Issuer), Times.Once);
	}

	// Nothing recorded about this server's own tokens is read for an assertion, so a revoked one from one of
	// its own tenants would pass.
	[Fact]
	public async Task AnIssuerThatIsATenantOfThisServer_IsRefused_EvenWhereTrusted()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		ValidationParameters? capturedParams = null;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.Callback(new Action<string, ValidationParameters>((_, p) => capturedParams = p))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt));
		mocks.IssuerProvider.Setup(p => p.IsTrustedIssuerAsync(It.IsAny<Abblix.Oidc.Server.Features.MultiTenancy.TenantDefinition>(), It.IsAny<string>())).ReturnsAsync(true);
		var tokenRequest = new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion };

		await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
		var validateIssuer = capturedParams.NotNull(nameof(capturedParams)).ValidateIssuer.NotNull(nameof(ValidationParameters.ValidateIssuer));

		Assert.False(await validateIssuer(SingleIssuer.Tenant.Issuer.OriginalString));
		Assert.True(await validateIssuer(Issuer));
	}

	[Theory]
	[InlineData(ClientSecurityProfile.Fapi2)]
	[InlineData(ClientSecurityProfile.None)]
	public async Task JwtValidation_UsesTheToleranceOfTheServingTenantsProfile(ClientSecurityProfile profile)
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		ValidationParameters? capturedParams = null;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.Callback(new Action<string, ValidationParameters>((_, p) => capturedParams = p))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt));
		var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();
		var tokenRequest = new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion };

		await handler.AuthorizeAsync(tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.Equal(
			SecurityProfileRequirements.Resolve(profile).ClockSkewOrDefault(),
			capturedParams.NotNull(nameof(capturedParams)).ClockSkew);
	}

	[Fact]
	public void GrantTypesSupported_ShouldReturnJwtBearer()
	{
		var (handler, _) = CreateHandler();

		var grantTypes = handler.GrantTypesSupported.ToArray();

		Assert.Single(grantTypes);
		Assert.Equal(GrantTypes.JwtBearer, grantTypes[0]);
	}

	[Fact]
	public async Task DifferentSubjects_ShouldReturnDistinctAuthSessions()
	{
		var (handler, mocks) = CreateHandler();
		var jwt1 = CreateValidJwt();
		jwt1.Payload.Subject = "user1@example.com";
		var jwt2 = CreateValidJwt();
		jwt2.Payload.Subject = "user2@example.com";

		mocks.JwtValidator
			.SetupSequence(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt1))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt2));

		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result1 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
		var result2 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result1.TryGetSuccess(out var grant1));
		Assert.True(result2.TryGetSuccess(out var grant2));
		Assert.Equal("user1@example.com", grant1.AuthSession.Subject);
		Assert.Equal("user2@example.com", grant2.AuthSession.Subject);
	}

	[Fact]
	public async Task TheIssuersKeys_AreReadPastTheCopyOnlyForTheRefetch()
	{
		const string issuer = "https://trusted-issuer.example.com";
		var (handler, mocks) = CreateHandler(tokenEndpoint: TokenEndpointUri);
		ValidationParameters? captured = null;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.Callback(new Action<string, ValidationParameters>((_, p) => captured = p))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));
		mocks.IssuerProvider
			.Setup(p => p.GetSigningKeysAsync(It.IsAny<TenantDefinition>(), issuer, It.IsAny<bool>()))
			.Returns(AsyncEnumerable.Empty<JsonWebKey>());

		await handler.AuthorizeAsync(
			SingleIssuer.Tenant,
			new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion },
			new ClientInfo(ClientId),
Mock.Of<IClientInfoProvider>(), 			TestContext.Current.CancellationToken);
		await captured!.ResolveIssuerSigningKeys!(issuer).ToArrayAsync(TestContext.Current.CancellationToken);
		await captured.RefetchIssuerSigningKeys!(issuer).ToArrayAsync(TestContext.Current.CancellationToken);

		mocks.IssuerProvider.Verify(p => p.GetSigningKeysAsync(It.IsAny<TenantDefinition>(), issuer, false), Times.Once);
		mocks.IssuerProvider.Verify(p => p.GetSigningKeysAsync(It.IsAny<TenantDefinition>(), issuer, true), Times.Once);
	}

	private record Mocks(
		Mock<IJsonWebTokenValidator> JwtValidator,
		Mock<IJwtBearerIssuerProvider> IssuerProvider,
		Mock<IReplayCache> ReplayCache,
		Mock<IRequestInfoProvider> RequestInfoProvider,
		Mock<ISessionIdGenerator> SessionIdGenerator,
		FakeTimeProvider TimeProvider);

	[System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S1172",
		Justification = "allowedAlgorithms is kept for call-site symmetry with SetupTrustedIssuer; tests set algorithms on the trusted issuer, not the handler.")]
	private static (JwtBearerGrantHandler Handler, Mocks Mocks) CreateHandler(
		Func<string>? sessionIdFactory = null,
		DateTimeOffset? fixedTime = null,
		string? tokenEndpoint = null,
		string? applicationUri = null,
		bool? strictAudienceValidation = null,
		bool? requireJti = null,
		int? maxJwtSize = null,
		TimeSpan? maxJwtAge = null,
		string[]? allowedAlgorithms = null,
		string[]? allowedTokenTypes = null,
		bool resolveEndpoints = true)
	{
		var jwtValidator = new Mock<IJsonWebTokenValidator>(MockBehavior.Strict);
		var issuerProvider = new Mock<IJwtBearerIssuerProvider>(MockBehavior.Strict);
		var replayCache = new Mock<IReplayCache>(MockBehavior.Strict);
		replayCache
			.Setup(c => c.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
			.ReturnsAsync(true);
		var requestInfoProvider = new Mock<IRequestInfoProvider>(MockBehavior.Strict);
		var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
		var timeProvider = fixedTime.HasValue
			? new FakeTimeProvider(fixedTime.Value)
			: new FakeTimeProvider();

		sessionIdGenerator
			.Setup(g => g.GenerateSessionId())
			.Returns(sessionIdFactory ?? (() => "session_123"));

		var options = new JwtBearerOptions { RequireJti = requireJti ?? false };
		// The audience tests set the obsolete setting to show that neither value changes what is accepted
#pragma warning disable CS0618
		if (strictAudienceValidation.HasValue)
			options = options with { StrictAudienceValidation = strictAudienceValidation.Value };
#pragma warning restore CS0618
		if (maxJwtSize.HasValue)
			options = options with { MaxJwtSize = maxJwtSize.Value };
		if (maxJwtAge.HasValue)
			options = options with { MaxJwtAge = maxJwtAge.Value };
		if (allowedTokenTypes != null)
			options = options with { AllowedTokenTypes = allowedTokenTypes };

		issuerProvider
			.Setup(p => p.Options)
			.Returns(options);

		issuerProvider
			.Setup(p => p.GetTrustedIssuerAsync(TestTenant.Matched, It.IsAny<string>()))
			.ReturnsAsync((TrustedIssuer?)null);

		requestInfoProvider
			.Setup(r => r.RequestUri)
			.Returns(new Uri(tokenEndpoint ?? "https://authorization-server.example.com/token"));

		requestInfoProvider
			.Setup(r => r.ApplicationUri)
			.Returns(new Uri(applicationUri ?? "https://authorization-server.example.com"));

		requestInfoProvider
			.Setup(r => r.RemoteIpAddress)
			.Returns(System.Net.IPAddress.Parse("192.168.1.100"));

		var logger = new Mock<Microsoft.Extensions.Logging.ILogger<JwtBearerGrantHandler>>();

		// The transport resolves the token endpoint on the host the request names, as a link generator does
		var endpointResolver = new Mock<IOidcEndpointResolver>();
		endpointResolver
			.Setup(r => r.Resolve(OidcEndpoints.Token))
			.Returns(new Uri(tokenEndpoint ?? "https://authorization-server.example.com/token"));
		var services = new ServiceCollection();
		services.AddScoped<IOidcEndpointResolver>(_ => endpointResolver.Object);

		var policyLogger = new Mock<Microsoft.Extensions.Logging.ILogger<JwtBearerAssertionPolicy>>().Object;
		var policy = resolveEndpoints
			? new JwtBearerAssertionPolicy(
				policyLogger,
				issuerProvider.Object,
				timeProvider,
				replayCache.Object,
				requestInfoProvider.Object,
				SingleIssuer.LicensedCatalog,
				services.BuildServiceProvider(validateScopes: true))
			: new JwtBearerAssertionPolicy(
				policyLogger,
				issuerProvider.Object,
				timeProvider,
				replayCache.Object,
				requestInfoProvider.Object,
				SingleIssuer.LicensedCatalog);

		var handler = new JwtBearerGrantHandler(
			logger.Object,
			new ProfiledJwtValidator(jwtValidator.Object),
			issuerProvider.Object,
			requestInfoProvider.Object,
			sessionIdGenerator.Object,
			timeProvider,
			policy);

		return (handler, new Mocks(jwtValidator, issuerProvider, replayCache, requestInfoProvider, sessionIdGenerator, timeProvider));
	}

	private static JsonWebToken CreateValidJwt()
	{
		return new JsonWebToken
		{
			Header = new JsonWebTokenHeader(new JsonObject()) { Algorithm = "RS256" },
			Payload = new JsonWebTokenPayload(new JsonObject())
			{
				Subject = Subject,
				Issuer = Issuer,
				IssuedAt = TimeProvider.System.GetUtcNow(),
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
				Audiences = ["https://authorization-server.example.com/token"]
			}
		};
	}

	private static void SetupValidJwtValidation(Mock<IJsonWebTokenValidator> validator, JsonWebToken jwt)
	{
		validator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(jwt));
	}

	private static void SetupInvalidJwtValidation(Mock<IJsonWebTokenValidator> validator)
	{
		validator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.ReturnsAsync((Result<JsonWebToken, JwtValidationError>)(new JwtValidationError(JwtError.InvalidToken, "Token expired")));
	}

	[Theory]
	[InlineData("none")]
	[InlineData("HS256")]
	[InlineData("HS384")]
	public async Task AlgorithmSubstitution_WithDisallowedAlgorithm_ShouldReject(string algorithm)
	{
		var (handler, mocks) = CreateHandler(allowedAlgorithms: ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]);
		var jwt = CreateValidJwt();
		jwt.Header.Algorithm = algorithm;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Theory]
	[InlineData("RS256")]
	[InlineData("ES256")]
	public async Task AlgorithmValidation_WithAllowedAlgorithm_ShouldSucceed(string algorithm)
	{
		var (handler, mocks) = CreateHandler(allowedAlgorithms: ["RS256", "ES256"]);
		var jwt = CreateValidJwt();
		jwt.Header.Algorithm = algorithm;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(Subject, grant.AuthSession.Subject);
	}

	// RFC 7523 section 3 lets the server refuse a repeated jti. The grant carries it, to be recorded only once
	// the checks following the handler pass too.
	[Fact]
	public async Task AJtiTheDeploymentRequires_IsCarriedOnTheGrant_NotRecordedByTheHandler()
	{
		var (handler, mocks) = CreateHandler(requireJti: true);
		var jwt = CreateValidJwt();
		jwt.Payload.JwtId = "unique-jti-12345";
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		var assertion = Assert.IsType<SingleUseAssertion>(grant.Redemption);
		Assert.Equal(
			(Issuer, "unique-jti-12345", jwt.Header.KeyId, jwt.Payload.ExpiresAt!.Value),
			(assertion.Issuer, assertion.JwtId, assertion.KeyId, assertion.ExpiresAt));
		mocks.ReplayCache.Verify(
			c => c.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()),
			Times.Never);
	}

	[Fact]
	public async Task AJtiTheDeploymentDoesNotRequire_IsNotCarriedOnTheGrant()
	{
		var (handler, mocks) = CreateHandler(requireJti: false);
		var jwt = CreateValidJwt();
		jwt.Payload.JwtId = "unique-jti-12345";
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Null(grant.Redemption);
	}

	// RFC 7523 section 3 requires exp: without it an assertion would never expire.
	[Fact]
	public async Task MissingExpirationClaim_ShouldReject()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		jwt.Payload.ExpiresAt = null;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	// RFC 7523 section 3 makes jti optional, so requiring it is this server's own setting.
	[Fact]
	public async Task ReplayProtection_WithMissingJti_WhenRequired_ShouldReject()
	{
		var (handler, mocks) = CreateHandler(requireJti: true);
		var jwt = CreateValidJwt();
		jwt.Payload.JwtId = null;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Fact]
	public async Task MaxJwtSize_WithOversizedAssertion_ShouldReject()
	{
		var (handler, _) = CreateHandler(maxJwtSize: 100);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = new string('x', 150),
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Fact]
	public async Task ScopeRestriction_WithUnauthorizedScope_ShouldReject()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer, allowedScopes: ["api.read"]);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = ["api.read", "api.write", "admin"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidScope, error.Error);
	}

	[Fact]
	public async Task ScopeRestriction_WithAuthorizedScopes_ShouldSucceed()
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer, allowedScopes: ["api.read", "api.write"]);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion,
			Scope = ["api.read"]
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(["api.read"], grant.Context.Scope);
	}

	// The assertion is a third party's, so an iat no date can hold must be a grant error, not an exception.
	[Fact]
	public async Task MaxJwtAge_WithAnIatOutsideTheRepresentableRange_ShouldReject()
	{
		var fixedTime = new DateTimeOffset(2024, 11, 20, 15, 30, 0, TimeSpan.Zero);
		var (handler, mocks) = CreateHandler(fixedTime: fixedTime, maxJwtAge: TimeSpan.FromMinutes(10));
		var jwt = CreateValidJwt();
		jwt.Payload.Json[JwtClaimTypes.IssuedAt] = 99999999999999L;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);

		var result = await handler.AuthorizeAsync(
			SingleIssuer.Tenant,
			new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion },
			new ClientInfo(ClientId),
Mock.Of<IClientInfoProvider>(), 			TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
		Assert.Contains(JwtClaimTypes.IssuedAt, error.ErrorDescription, StringComparison.Ordinal);
	}

	// RFC 7523 section 3 lets the server reject an iat too far in the past.
	[Fact]
	public async Task MaxJwtAge_WithOldJwt_ShouldReject()
	{
		var fixedTime = new DateTimeOffset(2024, 11, 20, 15, 30, 0, TimeSpan.Zero);
		var (handler, mocks) = CreateHandler(
			fixedTime: fixedTime,
			maxJwtAge: TimeSpan.FromMinutes(10));
		var jwt = CreateValidJwt();
		jwt.Payload.IssuedAt = fixedTime.AddMinutes(-30);
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Theory]
	[InlineData(ClientSecurityProfile.Fapi2, 12, false)]
	[InlineData(ClientSecurityProfile.Fapi2, 5, true)]
	[InlineData(ClientSecurityProfile.None, 12, true)]
	public async Task MaxJwtAge_AllowsTheToleranceOfTheServingTenantsProfile(
		ClientSecurityProfile profile, int issuedMinutesAgo, bool accepted)
	{
		var fixedTime = new DateTimeOffset(2024, 11, 20, 15, 30, 0, TimeSpan.Zero);
		var (handler, mocks) = CreateHandler(
			fixedTime: fixedTime,
			maxJwtAge: TimeSpan.FromMinutes(10));
		var jwt = CreateValidJwt();
		jwt.Payload.IssuedAt = fixedTime.AddMinutes(-issuedMinutesAgo);
		// An algorithm every profile admits, since what is under test is the assertion's age
		jwt.Header.Algorithm = SigningAlgorithms.ES256;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();
		var tokenRequest = new TokenRequest { GrantType = GrantTypes.JwtBearer, Assertion = Assertion };

		var result = await handler.AuthorizeAsync(tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		if (accepted)
		{
			Assert.True(result.TryGetSuccess(out _));
			return;
		}

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Fact]
	public async Task MaxJwtAge_WithFreshJwt_ShouldSucceed()
	{
		var fixedTime = new DateTimeOffset(2024, 11, 20, 15, 30, 0, TimeSpan.Zero);
		var (handler, mocks) = CreateHandler(
			fixedTime: fixedTime,
			maxJwtAge: TimeSpan.FromMinutes(10));
		var jwt = CreateValidJwt();
		jwt.Payload.IssuedAt = fixedTime.AddMinutes(-5);
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(Subject, grant.AuthSession.Subject);
	}

	// Omitting iat must not bypass the age limit.
	[Fact]
	public async Task MaxJwtAge_WithMissingIat_ShouldReject()
	{
		var fixedTime = new DateTimeOffset(2024, 11, 20, 15, 30, 0, TimeSpan.Zero);
		var (handler, mocks) = CreateHandler(
			fixedTime: fixedTime,
			maxJwtAge: TimeSpan.FromMinutes(10));
		var jwt = CreateValidJwt();
		jwt.Payload.IssuedAt = null;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	[Theory]
	[InlineData(JsonWebTokenTypes.AccessToken)]
	[InlineData(JwtTypes.RefreshToken)]
	[InlineData("text/jwt")]
	public async Task TokenTypeValidation_WithDisallowedType_ShouldReject(string tokenType)
	{
		var (handler, mocks) = CreateHandler(allowedTokenTypes: ["JWT"]);
		var jwt = CreateValidJwt();
		jwt.Header.Type = tokenType;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	// RFC 7523 defines no type, so an assertion without one is accepted.
	[Theory]
	[InlineData("JWT")]
	[InlineData("jwt")]
	[InlineData("Jwt")]
	[InlineData("application/JWT")]
	[InlineData(null)]
	public async Task TokenTypeValidation_WithAllowedType_ShouldSucceed(string? tokenType)
	{
		var (handler, mocks) = CreateHandler(allowedTokenTypes: ["JWT"]);
		var jwt = CreateValidJwt();
		jwt.Header.Type = tokenType;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(Subject, grant.AuthSession.Subject);
	}

	// RFC 7515 section 4.1.9 makes the short form and the application/ form one type.
	[Fact]
	public async Task TokenTypeValidation_WithPrefixedConfiguredType_AcceptsTheShortForm()
	{
		var (handler, mocks) = CreateHandler(allowedTokenTypes: ["application/JWT"]);
		var jwt = CreateValidJwt();
		jwt.Header.Type = JsonWebTokenTypes.Jwt;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(
			SingleIssuer.Tenant,
			tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out _));
	}

	// RFC 7523 defines no type, so with none configured a generic or unknown one is accepted.
	[Theory]
	[InlineData(JsonWebTokenTypes.Jwt)]
	[InlineData("application/custom-assertion+jwt")]
	[InlineData(null)]
	public async Task TokenTypeValidation_WhenNotConfigured_ShouldAcceptAnAssertion(string? tokenType)
	{
		var (handler, mocks) = CreateHandler(allowedTokenTypes: []);
		var jwt = CreateValidJwt();
		jwt.Header.Type = tokenType;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var clientInfo = new ClientInfo(ClientId);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetSuccess(out var grant));
		Assert.Equal(Subject, grant.AuthSession.Subject);
	}

	// RFC 8725 section 3.11: a token typed as another kind, an access or logout token, is not taken as a grant.
	[Theory]
	[InlineData(JsonWebTokenTypes.AccessToken)]
	[InlineData(JsonWebTokenTypes.LogoutToken)]
	[InlineData(JwtTypes.RefreshToken)]
	public async Task TokenTypeValidation_WhenNotConfigured_ShouldRefuseAnotherKindOfToken(string tokenType)
	{
		var (handler, mocks) = CreateHandler(allowedTokenTypes: []);
		var jwt = CreateValidJwt();
		jwt.Header.Type = tokenType;
		SetupValidJwtValidation(mocks.JwtValidator, jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer);
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(
			SingleIssuer.Tenant,
			tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
	}

	private static void SetupTrustedIssuer(
		Mock<IJwtBearerIssuerProvider> issuerProvider,
		string issuer,
		string[]? allowedAlgorithms = null,
		string[]? allowedScopes = null)
	{
		var trustedIssuer = new TrustedIssuer
		{
			Issuer = issuer,
			JwksUri = new Uri("https://trusted-idp.example.com/.well-known/jwks.json"),
			AllowedAlgorithms = allowedAlgorithms ?? ["RS256", "ES256"],
			AllowedScopes = allowedScopes
		};

		issuerProvider
			.Setup(p => p.GetTrustedIssuerAsync(TestTenant.Matched, issuer))
			.ReturnsAsync(trustedIssuer);
	}

	// FAPI 1.0 Part 2 section 8.6 names the algorithms used for any JWS, so RS256 is refused even where the
	// trusted issuer allows it.
	[Theory]
	[InlineData("RS256", false)]
	[InlineData("PS256", true)]
	public async Task AlgorithmValidation_UnderFapi1Advanced_AdmitsOnlyItsAlgorithms(string algorithm, bool accepted)
	{
		var (handler, mocks) = CreateHandler();
		var jwt = CreateValidJwt();
		jwt.Header.Algorithm = algorithm;
		mocks.JwtValidator
			.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
			.ReturnsAsync((string _, ValidationParameters parameters) =>
				parameters.AllowedSigningAlgorithms is { } allowed && !allowed.Contains(algorithm)
					? new JwtValidationError(JwtError.InvalidAlgorithm, "Outside the allowed list")
					: jwt);
		SetupTrustedIssuer(mocks.IssuerProvider, Issuer, allowedAlgorithms: ["RS256", "PS256"]);
		var clientInfo = new ClientInfo(ClientId) { SecurityProfile = ClientSecurityProfile.Fapi1Advanced };
		var tokenRequest = new TokenRequest
		{
			GrantType = GrantTypes.JwtBearer,
			Assertion = Assertion
		};

		var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

		Assert.Equal(accepted, result.TryGetSuccess(out _));
	}
}
