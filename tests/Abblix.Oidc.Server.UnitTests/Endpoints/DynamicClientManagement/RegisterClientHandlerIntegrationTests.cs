// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

// Goes through the handler resolved from DI, proving the support-gate validators take part in the pipeline
// a host invokes.
public class RegisterClientHandlerIntegrationTests
{
    private static IServiceProvider BuildProvider(
        Action<IServiceCollection>? configure = null,
        Action<OidcOptions>? configureOptions = null,
        Action<IServiceCollection>? afterServer = null)
    {
        var services = new ServiceCollection();

        // Host-level prerequisites every real ASP.NET host registers: memory-backed caches, and a stubbed
        // IUserCredentialsAuthenticator the password grant handler needs.
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        // Dynamic client registration is opt-in (off in the OidcEndpoints.Base set); register it explicitly
        // so this suite's DCR handlers and validators resolve.
        services.AddDynamicClientRegistration();

        // Apply per-test opt-ins (e.g. EnablePasswordGrant) BEFORE AddOidcServices: a grant handler must be
        // registered before AddOidcCore composes the handlers, otherwise the ordering guard rejects it.
        configure?.Invoke(services);

        services.AddOidcServices(opts =>
        {
            opts.Tenants.Add(new TenantDefinition
            {
                Id = TestIssuer.TenantId,
                Issuer = TestConstants.DefaultIssuer,
                ClientSecretEncryption = new ClientSecretEncryptionSettings
                {
                    Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                },
                SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],

                // Pairwise subjects, whose sector identifier document a registration may name for the server to fetch
                PairwiseSubject = new PairwiseSubjectSettings
                {
                    Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                },
            });

            // Initial access token gating is off, or it refuses the request before any support gate sees it.
            opts.RequireInitialAccessToken = false;

            // A test that exercises the initial access token gate re-enables it here.
            configureOptions?.Invoke(opts);
        });

        // Registrations that have to win over the server's own, which a typed HTTP client adds unconditionally
        afterServer?.Invoke(services);

        return services.ResolveToTheDeclaredTenant().BuildServiceProvider();
    }

    // Grants beyond the default list must be named, or the request never reaches the gate under test.
    private static Action<OidcOptions> Granting(params string[] grantTypes)
        => opts => opts.NewClientOptions = opts.NewClientOptions with { AllowedGrantTypes = grantTypes };

    private static ClientRegistrationRequest CreateRequest(
        string[][]? responseTypes = null,
        string[]? grantTypes = null) => new()
    {
        RedirectUris = [new Uri("https://client.example.com/callback")],
        ResponseTypes = responseTypes ?? [[ResponseTypes.Code]],
        GrantTypes = grantTypes ?? [GrantTypes.AuthorizationCode],
    };

    private static ClientRegistrationRequest CreateDpopBoundRequest() => new()
    {
        RedirectUris = [new Uri("https://client.example.com/callback")],
        ResponseTypes = [[ResponseTypes.Code]],
        GrantTypes = [GrantTypes.AuthorizationCode],
        DpopBoundAccessTokens = true,
    };

    [Fact]
    public async Task AnInitialAccessTokenRevokedByItsIdentifier_IsRefusedAtRegistration()
    {
        var provider = BuildProvider(configureOptions: opts => opts.RequireInitialAccessToken = true);
        var tenant = provider.GetRequiredService<ITenantAccessor>().CurrentTenant();
        var issued = await provider.GetRequiredService<IInitialAccessTokenService>().IssueTokenAsync(
            tenant, "registration-portal", provider.GetRequiredService<TimeProvider>().GetUtcNow(), TimeSpan.FromMinutes(5));
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        ClientRegistrationRequest Presenting() => CreateRequest() with
        {
            AuthorizationHeaderLines = [new System.Net.Http.Headers.AuthenticationHeaderValue(TokenTypes.Bearer, issued.EncodedJwt).ToString()],
        };

        Assert.True((await handler.HandleAsync(tenant, Presenting())).TryGetSuccess(out _));

        await provider.GetRequiredService<ITokenRegistry>().SetStatusAsync(
            tenant,
            issued.Token.Payload.JwtId.NotNull(nameof(JsonWebTokenPayload.JwtId)),
            JsonWebTokenStatus.Revoked,
            issued.Token.Payload.ExpiresAt.NotNull(nameof(JsonWebTokenPayload.ExpiresAt)));

        Assert.True((await handler.HandleAsync(tenant, Presenting())).TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
    }

    [Fact]
    public async Task HandleAsync_DefaultCodeFlowRequest_ReturnsSuccess()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), CreateRequest());

        Assert.True(result.TryGetSuccess(out _),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
    }

    [Fact]
    public async Task HandleAsync_TokenResponseType_WithoutEnableImplicitFlow_RejectsAtRegistration()
    {
        var provider = BuildProvider(configureOptions: Granting(GrantTypes.Implicit));
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateRequest(
            responseTypes: [[ResponseTypes.Token]],
            grantTypes: [GrantTypes.Implicit]);

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Contains(ResponseTypes.Token, error.ErrorDescription);
    }

    [Fact]
    public async Task HandleAsync_TokenResponseType_WithEnableImplicitFlow_Succeeds()
    {
        var provider = BuildProvider(s => s.EnableImplicitFlow(), Granting(GrantTypes.Implicit));
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateRequest(
            responseTypes: [[ResponseTypes.Token]],
            grantTypes: [GrantTypes.Implicit]);

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out _),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
    }

    [Fact]
    public async Task HandleAsync_PasswordGrant_WithoutEnablePasswordGrant_RejectsAtRegistration()
    {
        var provider = BuildProvider(configureOptions: Granting(GrantTypes.AuthorizationCode, GrantTypes.Password));
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateRequest(
            grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Password]);

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Contains(GrantTypes.Password, error.ErrorDescription);
    }

    [Fact]
    public async Task HandleAsync_PasswordGrant_WithEnablePasswordGrant_Succeeds()
    {
        var provider = BuildProvider(
            s => s.EnablePasswordGrant(),
            Granting(GrantTypes.AuthorizationCode, GrantTypes.Password));
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateRequest(
            grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Password]);

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out _),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
    }

    // RFC 9449 section 5.2 defines dpop_bound_access_tokens, echoed back per RFC 7591 section 3.2.1.
    [Fact]
    public async Task HandleAsync_DpopBoundAccessTokensTrue_RoundTripsAndEchoes()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        var clientInfoProvider = provider.GetRequiredService<Abblix.Oidc.Server.Features.ClientInformation.IClientInfoProvider>();

        var request = CreateDpopBoundRequest();

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out var success),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
        Assert.True(success.Metadata.DpopBoundAccessTokens);

        var stored = (await clientInfoProvider.FindClientAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), success.ClientId))
            .GetSuccess();
        Assert.True(stored.RequireDPoP);
    }

    // RFC 9449 section 5.2: an omitted dpop_bound_access_tokens is false.
    [Fact]
    public async Task HandleAsync_DpopBoundAccessTokensOmitted_DefaultsFalse()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        var clientInfoProvider = provider.GetRequiredService<Abblix.Oidc.Server.Features.ClientInformation.IClientInfoProvider>();

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), CreateRequest());

        Assert.True(result.TryGetSuccess(out var success));
        Assert.False(success.Metadata.DpopBoundAccessTokens);

        var stored = (await clientInfoProvider.FindClientAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), success.ClientId))
            .GetSuccess();
        Assert.False(stored.RequireDPoP);
    }

    // RFC 9700 section 2.1.1 requires PKCE for public clients. pkce_required is nullable so that an omitted value
    // is not copied onto the client over the server's default.
    [Fact]
    public async Task HandleAsync_PkceRequiredOmitted_StoredClientStillRequiresPkce()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        var clientInfoProvider = provider.GetRequiredService<Abblix.Oidc.Server.Features.ClientInformation.IClientInfoProvider>();

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), CreateRequest());

        Assert.True(result.TryGetSuccess(out var success));

        var stored = (await clientInfoProvider.FindClientAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), success.ClientId))
            .GetSuccess();
        Assert.True(stored.PkceRequired is null or true);
    }

    [Fact]
    public async Task HandleAsync_PkceRequiredFalse_StoredClientOptsOut()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        var clientInfoProvider = provider.GetRequiredService<Abblix.Oidc.Server.Features.ClientInformation.IClientInfoProvider>();

        var request = CreateRequest();
        request = request with { PkceRequired = false };

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out var success));

        var stored = (await clientInfoProvider.FindClientAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), success.ClientId))
            .GetSuccess();
        Assert.False(stored.PkceRequired);
    }

    // RFC 7591 section 3.2.1: the registration response echoes the registered client metadata.
    [Fact]
    public async Task HandleAsync_RegistrationResponse_EchoesRegisteredMetadata()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateDpopBoundRequest();

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.NotNull(success.Metadata.RedirectUris);
        Assert.Single(success.Metadata.RedirectUris);
        Assert.Equal(new Uri("https://client.example.com/callback"), success.Metadata.RedirectUris[0]);
        Assert.True(success.Metadata.DpopBoundAccessTokens);
    }

    // RFC 9701 section 6: introspection_signed_response_alg is echoed only when registered, the default none omitted.
    [Fact]
    public async Task HandleAsync_RegistrationResponse_EchoesIntrospectionSignedResponseAlg()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var withAlg = CreateRequest() with { IntrospectionSignedResponseAlg = SigningAlgorithms.RS256 };
        Assert.True((await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), withAlg)).TryGetSuccess(out var registered));
        Assert.Equal(SigningAlgorithms.RS256, registered.Metadata.IntrospectionSignedResponseAlg);

        var withoutAlg = CreateRequest();
        Assert.True((await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), withoutAlg)).TryGetSuccess(out var registeredDefault));
        Assert.Null(registeredDefault.Metadata.IntrospectionSignedResponseAlg);
    }

    // RFC 9126 section 6, RFC 9101 section 10.5, RFC 8705 section 3.4: the per-client enforcement flags.
    [Fact]
    public async Task HandleAsync_FapiEnforcementFlags_RoundTripAndEcho()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        var clientInfoProvider = provider.GetRequiredService<Abblix.Oidc.Server.Features.ClientInformation.IClientInfoProvider>();

        var request = CreateRequest() with
        {
            RequirePushedAuthorizationRequests = true,
            RequireSignedRequestObject = true,
            TlsClientCertificateBoundAccessTokens = true,
        };

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.True(success.Metadata.RequirePushedAuthorizationRequests);
        Assert.True(success.Metadata.RequireSignedRequestObject);
        Assert.True(success.Metadata.TlsClientCertificateBoundAccessTokens);

        var stored = (await clientInfoProvider.FindClientAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), success.ClientId))
            .GetSuccess();
        Assert.True(stored.RequirePushedAuthorizationRequests);
        Assert.True(stored.RequireSignedRequestObject);
        Assert.True(stored.TlsClientCertificateBoundAccessTokens);
    }

    [Fact]
    public async Task HandleAsync_WithMintedInitialAccessToken_Succeeds()
    {
        var provider = BuildProvider(configureOptions: opts => opts.RequireInitialAccessToken = true);
        var handler = provider.GetRequiredService<IRegisterClientHandler>();
        var initialAccessTokenService = provider.GetRequiredService<IInitialAccessTokenService>();
        var timeProvider = provider.GetRequiredService<TimeProvider>();

        var token = await initialAccessTokenService.IssueTokenAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(),
            subject: "registration-portal",
            issuedAt: timeProvider.GetUtcNow(),
            expiresIn: TimeSpan.FromHours(1));

        var request = CreateRequest() with
        {
            AuthorizationHeaderLines = [new System.Net.Http.Headers.AuthenticationHeaderValue(TokenTypes.Bearer, token.EncodedJwt).ToString()],
        };

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out _),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
    }

    private static ClientRegistrationRequest MachineClientRequest() => CreateRequest(
        responseTypes: [],
        grantTypes: [GrantTypes.ClientCredentials]);

    [Fact]
    public async Task ARegistrationTheHostsGrantTypesRefuse_MakesNoOutboundRequest()
    {
        var fetches = new CountingFetcher();
        var provider = BuildProvider(afterServer: services => services.AddSingleton<ISecureHttpFetcher>(fetches));
        var request = MachineClientRequest() with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifierUri = new Uri("https://sector.example.com/redirect_uris.json"),
        };

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.Equal(0, fetches.Count);
    }

    // The control for ARegistrationTheHostsGrantTypesRefuse_MakesNoOutboundRequest: here the fetch happens.
    [Fact]
    public async Task ARegistrationWithinTheHostsGrantTypes_FetchesItsSectorIdentifier()
    {
        var fetches = new CountingFetcher();
        var provider = BuildProvider(
            configureOptions: Granting(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials),
            afterServer: services => services.AddSingleton<ISecureHttpFetcher>(fetches));
        var request = MachineClientRequest() with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifierUri = new Uri("https://sector.example.com/redirect_uris.json"),
        };

        await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.Equal(1, fetches.Count);
    }

    private static Action<OidcOptions> GrantingTheDeviceGrant(params string[] grantTypes)
        => opts =>
        {
            Granting(grantTypes)(opts);
            opts.DeviceAuthorization = new DeviceAuthorizationOptions
            {
                VerificationUri = new Uri("https://op.example.com/device"),
                CodeLifetime = TimeSpan.FromMinutes(5),
                PollingInterval = TimeSpan.FromSeconds(5),
                DeviceCodeLength = 32,
                UserCodeLength = 8,
            };
        };

    private static ClientRegistrationRequest PairwiseDeviceRequest(
        string authMethod,
        Uri? redirectUri,
        Uri? jwksUri,
        Uri? sectorIdentifierUri = null,
        Uri? logoutUri = null) => new()
    {
        RedirectUris = redirectUri is null ? [] : [redirectUri],
        ResponseTypes = redirectUri is null ? [] : [[ResponseTypes.Code]],
        GrantTypes = redirectUri is null
            ? [GrantTypes.DeviceAuthorization]
            : [GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization],
        SubjectType = SubjectTypes.Pairwise,
        TokenEndpointAuthMethod = authMethod,
        JwksUri = jwksUri,
        SectorIdentifierUri = sectorIdentifierUri,
        BackChannelLogoutUri = logoutUri,
    };

    // A grant that names an end user and has no redirect gives the identifier to whoever holds a key of the client, so
    // the key has to be the one published within the sector, which a registration shows before anything is fetched
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, "https://app.a.example/keys", false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "https://app.b.example/keys", false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "https://app.a.example/keys", true)]
    public async Task ADeviceClientWithARedirectUri_RegistersOnlyWithItsKeysWithinItsSector(
        string authMethod, string jwksUri, bool registers)
    {
        var provider = BuildProvider(
            configure: s => s.AddDeviceAuthorization(),
            configureOptions: GrantingTheDeviceGrant(GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization));
        var tenant = provider.GetRequiredService<ITenantAccessor>().CurrentTenant();
        var request = PairwiseDeviceRequest(authMethod, new Uri("https://app.a.example/cb"), new Uri(jwksUri));

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(tenant, request);

        Assert.True(
            registers == result.TryGetSuccess(out var success),
            result.TryGetFailure(out var refusal) ? refusal.ErrorDescription : "registered");
        if (registers)
        {
            var stored = await provider.GetRequiredService<IClientInfoProvider>().FindClientAsync(tenant, success!.ClientId);
            Assert.Equal("app.a.example", stored.GetSuccess().SectorIdentifier);
        }
        else
        {
            Assert.Equal(ErrorCodes.InvalidClientMetadata, result.GetFailure().Error);
        }
    }

    // The control for the next test, which names the key of a client that has one on the host of its document
    [Fact]
    public async Task ADeviceClientWithOnlyASectorDocumentAndItsKeysThere_FetchesTheDocument()
    {
        var fetches = new CountingFetcher();
        var provider = BuildProvider(
            configure: s => s.AddDeviceAuthorization(),
            configureOptions: GrantingTheDeviceGrant(GrantTypes.DeviceAuthorization),
            afterServer: services => services.AddSingleton<ISecureHttpFetcher>(fetches));
        var request = PairwiseDeviceRequest(
            ClientAuthenticationMethods.PrivateKeyJwt,
            redirectUri: null,
            jwksUri: new Uri("https://victim.example/keys"),
            sectorIdentifierUri: new Uri("https://victim.example/sector.json"));

        await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.Equal(1, fetches.Count);
    }

    [Fact]
    public async Task ADeviceClientWithOnlyASectorDocumentAndASecret_IsRefusedBeforeTheDocumentIsFetched()
    {
        var fetches = new CountingFetcher();
        var provider = BuildProvider(
            configure: s => s.AddDeviceAuthorization(),
            configureOptions: GrantingTheDeviceGrant(GrantTypes.DeviceAuthorization),
            afterServer: services => services.AddSingleton<ISecureHttpFetcher>(fetches));
        var request = PairwiseDeviceRequest(
            ClientAuthenticationMethods.ClientSecretBasic,
            redirectUri: null,
            jwksUri: null,
            sectorIdentifierUri: new Uri("https://victim.example/sector.json"));

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.GetFailure().Error);
        Assert.Equal(0, fetches.Count);
    }

    [Theory]
    [InlineData("https://app.a.example/logout", true)]
    [InlineData("https://app.b.example/logout", false)]
    public async Task ABackChannelLogoutUri_IsAcceptedOnlyWithinTheSectorOfAPairwiseClient(string logoutUri, bool registers)
    {
        var provider = BuildProvider();
        var request = CreateRequest() with
        {
            RedirectUris = [new Uri("https://app.a.example/cb")],
            SubjectType = SubjectTypes.Pairwise,
            BackChannelLogoutUri = new Uri(logoutUri),
        };

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.Equal(registers, result.TryGetSuccess(out _));
    }

    private sealed class CountingFetcher : ISecureHttpFetcher
    {
        private int _count;

        public int Count => _count;

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri, bool refetch = false)
        {
            Interlocked.Increment(ref _count);
            return Task.FromResult<Result<T, OidcError>>(
                new OidcError(ErrorCodes.InvalidClientMetadata, "The document is not served"));
        }
    }

    [Fact]
    public async Task AMachineClient_RegisteringOpenlyUnderTheDefaultGrantTypes_IsRefused()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var result = await handler.HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), MachineClientRequest());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task AClientRegisteringOpenlyUnderTheDefaultResources_IsAllowedNoResource()
    {
        var provider = BuildProvider();
        var tenant = provider.GetRequiredService<ITenantAccessor>().CurrentTenant();

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(tenant, CreateRequest());

        Assert.True(result.TryGetSuccess(out var success));
        Assert.Equal([], success.Metadata.AllowedResources!);
        var stored = await provider.GetRequiredService<IClientInfoProvider>().FindClientAsync(tenant, success.ClientId);
        Assert.True(stored.TryGetSuccess(out var client));
        Assert.False(client.MayGetTokenFor(new Uri("https://orders.example.com")));
    }

    [Fact]
    public async Task AMachineClient_RegisteringOpenlyWithinTheHostsSet_IsRegistered()
    {
        var provider = BuildProvider(
            configureOptions: Granting(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials));
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var result = await handler.HandleAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), MachineClientRequest());

        Assert.True(result.TryGetSuccess(out _),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
    }

    private static async Task<ClientRegistrationRequest> WithInitialAccessToken(
        IServiceProvider provider,
        ClientRegistrationRequest request)
    {
        var token = await provider.GetRequiredService<IInitialAccessTokenService>().IssueTokenAsync(
            provider.GetRequiredService<ITenantAccessor>().CurrentTenant(),
            "registration-portal",
            provider.GetRequiredService<TimeProvider>().GetUtcNow(),
            TimeSpan.FromHours(1));
        return request with
        {
            AuthorizationHeaderLines = [new System.Net.Http.Headers.AuthenticationHeaderValue(TokenTypes.Bearer, token.EncodedJwt).ToString()],
        };
    }

    // A NewClientOptions service would let a host set values with no effect: OidcOptions holds the one place.
    [Fact]
    public void TheSettingsForNewClients_AreNoServiceOfTheirOwn()
        => Assert.Null(BuildProvider().GetService<NewClientOptions>());

    [Fact]
    public async Task AMachineClient_RegisteringWithAnInitialAccessTokenUnderTheDefaultGrantTypes_IsRefused()
    {
        var provider = BuildProvider(configureOptions: opts => opts.RequireInitialAccessToken = true);
        var tenant = provider.GetRequiredService<ITenantAccessor>().CurrentTenant();
        var request = await WithInitialAccessToken(provider, MachineClientRequest());

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    [Fact]
    public async Task AMachineClient_RegisteringWithAnInitialAccessTokenWithinTheHostsSet_IsRegistered()
    {
        var provider = BuildProvider(configureOptions: opts =>
        {
            opts.RequireInitialAccessToken = true;
            Granting(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials)(opts);
        });
        var tenant = provider.GetRequiredService<ITenantAccessor>().CurrentTenant();
        var request = await WithInitialAccessToken(provider, MachineClientRequest());

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(tenant, request);

        Assert.True(result.TryGetSuccess(out _),
            $"Expected success but got error: {(result.TryGetFailure(out var err) ? err.ErrorDescription : "<unknown>")}");
    }

    [Fact]
    public async Task AClientRegisteringWithAnInitialAccessTokenUnderTheDefaultResources_IsAllowedNoResource()
    {
        var provider = BuildProvider(configureOptions: opts => opts.RequireInitialAccessToken = true);
        var tenant = provider.GetRequiredService<ITenantAccessor>().CurrentTenant();
        var request = await WithInitialAccessToken(provider, CreateRequest());

        var result = await provider.GetRequiredService<IRegisterClientHandler>().HandleAsync(tenant, request);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.Equal([], success.Metadata.AllowedResources!);
        var stored = await provider.GetRequiredService<IClientInfoProvider>().FindClientAsync(tenant, success.ClientId);
        Assert.True(stored.TryGetSuccess(out var client));
        Assert.False(client.MayGetTokenFor(new Uri("https://orders.example.com")));
    }

    [Theory]
    [InlineData(SigningAlgorithms.HS256)]
    [InlineData(SigningAlgorithms.HS512)]
    public async Task HandleAsync_HmacIdTokenSignedResponseAlg_RejectsAtRegistration(string algorithm)
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateRequest() with { IdTokenSignedResponseAlg = algorithm };

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
    }

    // RFC 7591 section 3.2.1: grant_types, response_types and scope are read back from the stored registration,
    // so a client learns the server-assigned defaults.
    [Fact]
    public async Task HandleAsync_RegistrationResponse_EchoesGrantResponseTypesAndScope()
    {
        var provider = BuildProvider();
        var handler = provider.GetRequiredService<IRegisterClientHandler>();

        var request = CreateRequest() with { Scope = [Scopes.OpenId, Scopes.Profile] };

        var result = await handler.HandleAsync(provider.GetRequiredService<ITenantAccessor>().CurrentTenant(), request);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.Equal([GrantTypes.AuthorizationCode], success.Metadata.GrantTypes!);
        Assert.Equal([[ResponseTypes.Code]], success.Metadata.ResponseTypes);
        Assert.Equal([Scopes.OpenId, Scopes.Profile], success.Metadata.Scope!);
    }
}
