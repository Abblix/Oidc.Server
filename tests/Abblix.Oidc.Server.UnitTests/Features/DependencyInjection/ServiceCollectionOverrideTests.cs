// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Jwt.Encryption;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Jwt.Signing;

using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.Common;
using System.Threading.RateLimiting;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.MinimalApi;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using Moq;

using Xunit;
using Abblix.Utils;

namespace Abblix.Oidc.Server.UnitTests.Features.DependencyInjection;

public class ServiceCollectionOverrideTests
{
    [Fact]
    public void AddAuthServiceJwt_HostPreregisteredKeysProvider_Wins()
    {
        var services = new ServiceCollection();
        var stub = new Mock<IAuthServiceKeysProvider>().Object;
        services.AddSingleton<IAuthServiceKeysProvider>(stub);

        services.AddAuthServiceJwt();

        var descriptors = services
            .Where(d => d.ServiceType == typeof(IAuthServiceKeysProvider))
            .ToList();

        Assert.Single(descriptors);
        Assert.Same(stub, descriptors[0].ImplementationInstance);
    }

    [Fact]
    public void AddAuthServiceJwt_InvokedTwice_DefaultsRegisteredOnce()
    {
        // TryAdd* guarantees the library's own default doesn't accumulate on repeated calls.
        var services = new ServiceCollection();

        services.AddAuthServiceJwt();
        services.AddAuthServiceJwt();

        Assert.Single(services, d => d.ServiceType == typeof(IAuthServiceKeysProvider));
        Assert.Single(services, d => d.ServiceType == typeof(IAuthServiceJwtFormatter));
        Assert.Single(services, d => d.ServiceType == typeof(IAuthServiceJwtValidator));
    }

    [Fact]
    public void AddClientAuthentication_InvokedTwice_FailsLoudInsteadOfRecomposing()
    {
        // A second call would rebuild a self-referential composite that deadlocks on the first resolve
        var services = new ServiceCollection();

        services.AddClientAuthentication();

        var ex = Assert.Throws<InvalidOperationException>(() => services.AddClientAuthentication());
        Assert.Contains(nameof(IClientAuthenticator), ex.Message);
    }

    [Fact]
    public void AddClientAuthentication_ThrottlingIsOutermost()
    {
        // The throttle is outermost so a refusal is cheap. The profile decorator sits beneath it, outside the
        // composite, so the credential form cannot decide whether the profile is applied.
        var services = new ServiceCollection();

        services.AddClientAuthentication();

        // Resolved rather than read off the descriptor: Decorate registers an object-typed factory,
        // whose implementation type a descriptor cannot be asked for.
        services.AddLogging();
        services.AddOptions<OidcOptions>();
        services.AddSingleton(new Mock<IClientInfoProvider>().Object);
        services.AddSingleton(new Mock<Abblix.Oidc.Server.Features.ClientInformation.IClientKeysProvider>().Object);
        services.AddSingleton(Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());
        services.AddSingleton(new Mock<IRequestInfoProvider>().Object);
        services.AddSingleton(new Mock<IJsonWebTokenValidator>().Object);
        services.AddSingleton<ProfiledJwtValidator>();
        services.AddSingleton(new Mock<IJsonWebTokenCreator>().Object);
        services.AddSingleton<Abblix.Oidc.Server.Features.Tokens.Formatters.ProfiledJwtIssuer>();
        services.AddSingleton(Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestEncryptionAlgorithms.Every);
        services.AddSingleton<Abblix.Oidc.Server.Features.Tokens.Formatters.ClientEncryptionKeyResolver>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(new Mock<Abblix.Oidc.Server.Features.Hashing.IHashService>().Object);
        services.AddSingleton(new Mock<IClientJwtValidator>().Object);
        services.AddSingleton(SingleIssuer.Accessor);
        services.AddSingleton(Mock.Of<ITenantCatalog>());
        services.AddSingleton(new Mock<IReplayCache>().Object);

        var authenticator = services.BuildServiceProvider().GetRequiredService<IClientAuthenticator>();

        Assert.IsType<ThrottledClientAuthenticator>(authenticator);
    }

    // The outermost layer's type cannot show that the profile decorator is still beneath it
    [Fact]
    public async Task AddClientAuthentication_AClientThatCannotSatisfyTheProfile_IsStillRefused()
    {
        var services = new ServiceCollection();
        services.AddClientAuthentication();

        // A client authenticating with nothing cannot satisfy FAPI 2, which is what the decorator answers.
        var publicClient = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };

        var clients = new Mock<IClientInfoProvider>();
        clients.Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId)).ReturnsAsync(publicClient);

        services.AddLogging();
        services.AddSingleton(clients.Object);
        // The profile forbids RSA1_5, so the client's key set is read; it publishes none
        var keys = new Mock<Abblix.Oidc.Server.Features.ClientInformation.IClientKeysProvider>();
        keys.Setup(k => k.GetEncryptionKeys(It.IsAny<ClientInfo>())).Returns(AsyncEnumerable.Empty<Abblix.Jwt.JsonWebKey>());
        services.AddSingleton(keys.Object);
        services.AddSingleton(Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());
        services.AddSingleton(new Mock<IRequestInfoProvider>().Object);
        services.AddSingleton(new Mock<IJsonWebTokenValidator>().Object);
        services.AddSingleton<ProfiledJwtValidator>();
        services.AddSingleton(new Mock<IJsonWebTokenCreator>().Object);
        services.AddSingleton<Abblix.Oidc.Server.Features.Tokens.Formatters.ProfiledJwtIssuer>();
        services.AddSingleton(Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestEncryptionAlgorithms.Every);
        services.AddSingleton<Abblix.Oidc.Server.Features.Tokens.Formatters.ClientEncryptionKeyResolver>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(new Mock<Abblix.Oidc.Server.Features.Hashing.IHashService>().Object);
        services.AddSingleton(new Mock<IClientJwtValidator>().Object);
        var fapi2 = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 };
        services.AddSingleton(SingleIssuer.AccessorOf(fapi2));
        services.AddSingleton(Mock.Of<ITenantCatalog>());
        services.AddSingleton(new Mock<IReplayCache>().Object);

        var authenticator = services.BuildServiceProvider().GetRequiredService<IClientAuthenticator>();

        var authenticated = await authenticator.TryAuthenticateClientAsync(
            fapi2.ToTenant(),
            new ClientRequest { ClientId = TestConstants.DefaultClientId },
            clients.Object);

        Assert.False(authenticated.TryGetSuccess(out _));
    }

    [Fact]
    public async Task AddClientAuthentication_AClientRegisteredOnlyAtAnotherTenant_IsRefused()
    {
        var services = new ServiceCollection();
        services.AddClientAuthentication();

        var acme = new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com/acme") };
        var globex = new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/globex") };
        var publicClient = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };
        var clients = new Mock<IClientInfoProvider>();
        clients
            .Setup(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), TestConstants.DefaultClientId))
            .ReturnsAsync((TenantDefinition tenant, string _) => tenant.Id == globex.Id ? publicClient : ClientAbsence.Unknown);

        services.AddLogging();
        services.AddSingleton(clients.Object);
        services.AddSingleton(new Mock<Abblix.Oidc.Server.Features.ClientInformation.IClientKeysProvider>().Object);
        services.AddSingleton(Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());
        services.AddSingleton(new Mock<IRequestInfoProvider>().Object);
        services.AddSingleton(new Mock<IJsonWebTokenValidator>().Object);
        services.AddSingleton<ProfiledJwtValidator>();
        services.AddSingleton(new Mock<IJsonWebTokenCreator>().Object);
        services.AddSingleton<Abblix.Oidc.Server.Features.Tokens.Formatters.ProfiledJwtIssuer>();
        services.AddSingleton(Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestEncryptionAlgorithms.Every);
        services.AddSingleton<Abblix.Oidc.Server.Features.Tokens.Formatters.ClientEncryptionKeyResolver>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(new Mock<Abblix.Oidc.Server.Features.Hashing.IHashService>().Object);
        services.AddSingleton(new Mock<IClientJwtValidator>().Object);
        services.AddSingleton(SingleIssuer.Accessor);
        services.AddSingleton(Mock.Of<ITenantCatalog>());
        services.AddSingleton(new Mock<IReplayCache>().Object);

        var authenticator = services.BuildServiceProvider().GetRequiredService<IClientAuthenticator>();
        var request = new ClientRequest { ClientId = TestConstants.DefaultClientId };

        Assert.False((await authenticator.TryAuthenticateClientAsync(acme, request, clients.Object)).TryGetSuccess(out _));
        Assert.True((await authenticator.TryAuthenticateClientAsync(globex, request, clients.Object)).TryGetSuccess(out _));
    }

    [Fact]
    public void AddDPoP_HostPreregisteredProofValidator_Wins()
    {
        var services = new ServiceCollection();
        var stub = new Mock<IProofValidator>().Object;
        services.AddSingleton<IProofValidator>(stub);

        services.AddDPoP();

        var descriptors = services
            .Where(d => d.ServiceType == typeof(IProofValidator))
            .ToList();

        Assert.Single(descriptors);
        Assert.Same(stub, descriptors[0].ImplementationInstance);
    }

    [Fact]
    public void AddDPoP_InvokedTwice_DefaultsRegisteredOnce()
    {
        var services = new ServiceCollection();

        services.AddDPoP();
        services.AddDPoP();

        Assert.Single(services, d => d.ServiceType == typeof(IProofValidator));
    }

    [Fact]
    public async Task AddDPoP_HostRegisteredItsOwnReplayCache_StaysInCharge()
    {
        // A host picks where replay state lives and the server only decorates it, so the host's store keeps deciding
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDistributedMemoryCache();
        services.Configure<Abblix.Oidc.Server.Common.Configuration.OidcOptions>(_ => { });

        var host = new Mock<IReplayCache>();
        host.Setup(cache => cache.TryReserveAsync(
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);
        services.AddSingleton(host.Object);

        services.AddDPoP();

        await using var provider = services.BuildServiceProvider();
        var reserved = await provider.GetRequiredService<IReplayCache>()
            .TryReserveAsync(
                "jti-1",
                DateTimeOffset.FromUnixTimeSeconds(1754040000),
                TestContext.Current.CancellationToken);

        Assert.False(reserved);
        host.Verify(
            cache => cache.TryReserveAsync(
                "jti-1", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public void AddDPoP_AndClientAuthentication_RegisterOneReplayCache()
    {
        // The server's policy is applied by decoration, so wrapping the cache twice would skew retention
        // and log every reservation twice
        var services = new ServiceCollection();

        services.AddDPoP();
        services.AddClientAuthentication();
        services.AddDPoP();

        Assert.Single(services, d => d.ServiceType == typeof(IReplayCache) && !d.IsKeyedService);
    }

    [Fact]
    public void AddClientInformation_HostPreregisteredClientInfoProvider_Wins()
    {
        // A host storing clients in its own database needs alias registrations to honor its pre-registration
        var services = new ServiceCollection();
        var stub = new Mock<IClientInfoProvider>().Object;
        services.AddSingleton<IClientInfoProvider>(stub);

        services.AddClientInformation();

        var descriptors = services
            .Where(d => d.ServiceType == typeof(IClientInfoProvider))
            .ToList();

        Assert.Single(descriptors);
        Assert.Same(stub, descriptors[0].ImplementationInstance);
    }

    [Fact]
    public void AddClientInformation_HostPreregisteredClientInfoManager_Wins()
    {
        var services = new ServiceCollection();
        var stub = new Mock<IClientInfoManager>().Object;
        services.AddSingleton<IClientInfoManager>(stub);

        services.AddClientInformation();

        var descriptors = services
            .Where(d => d.ServiceType == typeof(IClientInfoManager))
            .ToList();

        Assert.Single(descriptors);
        Assert.Same(stub, descriptors[0].ImplementationInstance);
    }

    // The library wraps the host's handler in its endpoint span, so the resolved instance is not the stub itself
    [Fact]
    public async Task AddAuthorizationEndpoint_HostPreregisteredAuthorizationHandler_Wins()
    {
        // Logging is the host's, as every host has it: the endpoint's decorator logs a refused request
        var services = new ServiceCollection().AddLogging();
        var stub = new Mock<IAuthorizationHandler>();
        services.AddSingleton(stub.Object);

        services.AddAuthorizationEndpoint();

        Assert.Single(services, d => d.ServiceType == typeof(IAuthorizationHandler));
        await using var provider = services.BuildServiceProvider();
        var request = new AuthorizationRequest();
        await provider.GetRequiredService<IAuthorizationHandler>().HandleAsync(SingleIssuer.Tenant, request);
        stub.Verify(handler => handler.HandleAsync(TestTenant.Matched, request), Times.Once);
    }

    [Fact]
    public async Task AddAuthServiceJwt_HostStub_ResolvesToStub()
    {
        var services = new ServiceCollection();
        var stub = new Mock<IAuthServiceKeysProvider>().Object;
        services.AddSingleton<IAuthServiceKeysProvider>(stub);

        services.AddAuthServiceJwt();

        await using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IAuthServiceKeysProvider>();

        Assert.Same(stub, resolved);
    }

    [Fact]
    public void AddOidcMinimalApi_RegistersDefaultAuthSessionService()
    {
        // As MVC does, this transport must register a default session service, or a host without its own fails
        // at request time
        var services = new ServiceCollection();

        services.AddOidcMinimalApi();

        var descriptor = Assert.Single(services, d => d.ServiceType == typeof(IAuthSessionService));
        Assert.Equal(typeof(AuthenticationSchemeAdapter), descriptor.ImplementationType);
        Assert.Equal(ServiceLifetime.Scoped, descriptor.Lifetime);
    }

    [Fact]
    public void AddOidcMinimalApi_HostPreregisteredAuthSessionService_Wins()
    {
        var services = new ServiceCollection();
        var stub = new Mock<IAuthSessionService>().Object;
        services.AddSingleton(stub);

        services.AddOidcMinimalApi();

        var descriptor = Assert.Single(services, d => d.ServiceType == typeof(IAuthSessionService));
        Assert.Same(stub, descriptor.ImplementationInstance);
    }

    // A host counting requests its own way, across nodes or on a sliding window, registers its limiter under the key
    [Theory]
    [InlineData(CallerRateLimiters.Introspection)]
    [InlineData(CallerRateLimiters.Revocation)]
    public void AnEndpoint_HostPreregisteredCallerRateLimiter_Wins(string key)
    {
        var services = new ServiceCollection();
        var hostLimiter = CallerRateLimiters.Create(new CallerRateLimitOptions { PermitLimit = null });
        services.AddKeyedSingleton(key, hostLimiter);

        services.AddIntrospection();
        services.AddRevocation();

        var descriptor = Assert.Single(
            services,
            d => d.ServiceType == typeof(PartitionedRateLimiter<(string ClientId, string? Source)>)
                 && Equals(d.ServiceKey, key));

        Assert.Same(hostLimiter, descriptor.KeyedImplementationInstance);
    }

    // A client flooding introspection must still be able to revoke a token it believes is stolen
    [Fact]
    public void TheTwoEndpoints_EachSpendTheirOwnBudget()
    {
        var services = new ServiceCollection();
        services.AddIntrospection();
        services.AddRevocation();
        services.AddOidcCore(options =>
        {
            // Resolving a limiter reads the options, and the options refuse a server that could issue no token
            // at all - so the composition needs a signing key before it will hand out anything.
            options.Tenants.Add(new TenantDefinition
            {
                Id = TestIssuer.TenantId,
                Issuer = TestConstants.DefaultIssuer,
                SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],
            });
        });
        using var provider = services.BuildServiceProvider();

        var introspection = provider
            .GetRequiredKeyedService<PartitionedRateLimiter<(string ClientId, string? Source)>>(
                CallerRateLimiters.Introspection);
        var revocation = provider
            .GetRequiredKeyedService<PartitionedRateLimiter<(string ClientId, string? Source)>>(
                CallerRateLimiters.Revocation);

        Assert.NotSame(introspection, revocation);
    }

    // A host keeping no users, as one serving client credentials alone, registers no user information provider
    [Fact]
    public async Task WithoutAProviderOfUserInformation_TheTokenServicesAreBuilt_AndKnowNoUser()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOidcCore(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
        });
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IIdentityTokenService>());
        Assert.Null(await scope.ServiceProvider.GetRequiredService<IUserInfoProvider>()
            .GetUserInfoAsync(SingleIssuer.Tenant, new AuthSession("alice", "s", DateTimeOffset.UnixEpoch, "local"), []));
    }

    // A host serving end users that forgot its provider learns of it only from the log
    [Fact]
    public async Task TheStandInForAProviderOfUserInformation_WarnsWhenAskedAboutAUser()
    {
        var records = new RecordingLoggerFactory();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(records);
        services.AddLogging();
        services.AddOidcCore(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
        });
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IUserInfoProvider>()
            .GetUserInfoAsync(SingleIssuer.Tenant, new AuthSession("alice", "s", DateTimeOffset.UnixEpoch, "local"), []);

        var record = Assert.Single(records.Entries, entry => entry.EventId.Id == LogEvents.Misc.NoUserInfoProvider.NoProviderRegistered);
        Assert.Equal(LogLevel.Warning, record.Level);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AProviderOfUserInformationTheHostRegisters_IsTheOneUsed(bool registeredFirst)
    {
        var hosts = new Mock<IUserInfoProvider>().Object;
        var services = new ServiceCollection();
        services.AddLogging();
        if (registeredFirst)
            services.AddSingleton(hosts);

        services.AddOidcCore(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
        });
        if (!registeredFirst)
            services.AddSingleton(hosts);

        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        Assert.Same(hosts, scope.ServiceProvider.GetRequiredService<IUserInfoProvider>());
    }

    [Fact]
    public void AddOidcMinimalApi_EveryEndpointOptedIn_GraphValidates()
    {
        // The host implements IUserInfoProvider alone, so ValidateOnBuild finds any default the adapter or core
        // fails to register, which would otherwise be an HTTP 500 at request time
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRouting();
        services.AddMemoryCache();
        services.AddDistributedMemoryCache();
        services.AddAuthentication().AddCookie();
        services.AddSingleton(new Mock<IUserInfoProvider>().Object);

        // Grant-bearing opt-ins precede AddOidcMinimalApi so AddOidcCore composes their grant handlers
        services.AddDeviceAuthorization();
        services.AddBackChannelAuthentication();
        services.AddRevocation();
        services.AddIntrospection();
        services.AddCheckSession();
        services.AddDynamicClientRegistration();

        // Both logout channels, or no host validates the call sites of what a channel adds. The back channel's
        // typed client has no dependency graph for ValidateOnBuild to walk.
        services.AddFrontChannelLogout();
        services.AddBackChannelLogout();

        services.AddOidcServices(_ => { });
        services.AddRichAuthorizationRequests();

        using var provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
    }

    // A signing algorithm the library does not ship (secp256k1); models a host bringing its own signer.
    private const string HostSigningAlgorithm = "ES256K";

    // A key-management algorithm the library does not ship (ECDH-ES); models a host bringing its own encryptor.
    private const string HostKeyManagementAlgorithm = "ECDH-ES";

    [Fact]
    public void AddJsonWebTokens_HostPreregisteredKeyedSigner_Wins()
    {
        // A host's own signer, such as an HSM-backed one, under a built-in algorithm key must not be shadowed
        var services = new ServiceCollection();
        var stub = new HostRsaSigner();
        services.AddKeyedSingleton<ISignatureAlgorithm<RsaJsonWebKey>>(SigningAlgorithms.RS256, stub);

        services.AddJsonWebTokens();

        var descriptor = Assert.Single(
            services,
            d => d.ServiceType == typeof(ISignatureAlgorithm<RsaJsonWebKey>) &&
                 Equals(d.ServiceKey, SigningAlgorithms.RS256));
        Assert.Same(stub, descriptor.KeyedImplementationInstance);
    }

    [Fact]
    public void AddJsonWebTokens_HostPreregisteredCreator_Wins()
    {
        var services = new ServiceCollection();
        var stub = new Mock<IJsonWebTokenCreator>().Object;
        services.AddSingleton(stub);

        services.AddJsonWebTokens();

        var descriptor = Assert.Single(services, d => d.ServiceType == typeof(IJsonWebTokenCreator));
        Assert.Same(stub, descriptor.ImplementationInstance);
    }

    [Fact]
    public void AddJsonWebTokens_HostPreregisteredSigner_Wins()
    {
        // The signing orchestrator is part of the public JWT surface; a host that fronts an external
        // key custodian may replace it wholesale. The library's TryAdd default must not shadow it.
        var services = new ServiceCollection();
        var stub = new Mock<IJsonWebTokenSigner>().Object;
        services.AddSingleton(stub);

        services.AddJsonWebTokens();

        var descriptor = Assert.Single(services, d => d.ServiceType == typeof(IJsonWebTokenSigner));
        Assert.Same(stub, descriptor.ImplementationInstance);
    }

    [Fact]
    public void AddJsonWebTokens_HostPreregisteredEncryptor_Wins()
    {
        // Symmetric with the signer: the encryption orchestrator is public and host-replaceable.
        var services = new ServiceCollection();
        var stub = new Mock<IJsonWebTokenEncryptor>().Object;
        services.AddSingleton(stub);

        services.AddJsonWebTokens();

        var descriptor = Assert.Single(services, d => d.ServiceType == typeof(IJsonWebTokenEncryptor));
        Assert.Same(stub, descriptor.ImplementationInstance);
    }

    [Fact]
    public void AddJsonWebTokens_InvokedTwice_DefaultsRegisteredOnce()
    {
        var services = new ServiceCollection();

        services.AddJsonWebTokens();
        services.AddJsonWebTokens();

        Assert.Single(services, d => d.ServiceType == typeof(IJsonWebTokenCreator));
        Assert.Single(services, d => d.ServiceType == typeof(IJsonWebTokenValidator));
        Assert.Single(
            services,
            d => d.ServiceType == typeof(ISignatureAlgorithm<RsaJsonWebKey>) &&
                 Equals(d.ServiceKey, SigningAlgorithms.RS256));
        Assert.Single(
            services,
            d => d.ServiceType == typeof(IKeyManagementAlgorithm<RsaJsonWebKey>) &&
                 Equals(d.ServiceKey, EncryptionAlgorithms.KeyManagement.RsaOaep256));
    }

    [Fact]
    public void AddJsonWebTokens_HostRegisteredSigningAlgorithm_IsAdvertised()
    {
        // An algorithm under a host's own 'alg' key takes part in signing, so discovery must advertise it in
        // *_signing_alg_values_supported
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddKeyedSingleton<ISignatureAlgorithm<EllipticCurveJsonWebKey>>(
            HostSigningAlgorithm, new HostEllipticCurveSigner());

        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();
        Assert.Contains(
            HostSigningAlgorithm,
            provider.GetRequiredService<IJsonWebTokenCreator>().SignedResponseAlgorithmsSupported);
        Assert.Contains(
            HostSigningAlgorithm,
            provider.GetRequiredService<IJsonWebTokenValidator>().SigningAlgorithmsSupported);
    }

    [Fact]
    public void AddJsonWebTokens_HostRegisteredKeyManagementAlgorithm_IsAdvertised()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddKeyedSingleton<IKeyManagementAlgorithm<EllipticCurveJsonWebKey>>(
            HostKeyManagementAlgorithm, new HostEllipticCurveKeyEncryptor());

        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();
        Assert.Contains(
            HostKeyManagementAlgorithm,
            provider.GetRequiredService<IJsonWebTokenValidator>().EncryptionAlgorithmsSupported);
    }

    // PBES2 is off by default: an inbound p2c header dictates PBKDF2 work before authentication (CVE-2022-36083 class)
    [Fact]
    public void AddPbes2KeyManagement_OptsInPbes2Algorithms()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);

        services.AddPbes2KeyManagement();
        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();
        var advertised = provider.GetRequiredService<IJsonWebTokenValidator>().EncryptionAlgorithmsSupported.ToList();

        Assert.Contains(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW, advertised);
        Assert.Contains(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha384Aes192KW, advertised);
        Assert.Contains(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha512Aes256KW, advertised);
    }

    // RSA1_5 is off by default: NIST SP 800-131A Rev. 2 disallows PKCS#1 v1.5 key transport
    [Fact]
    public void AddRsaPkcs1KeyManagement_OptsInRsa1_5()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);

        services.AddRsaPkcs1KeyManagement();
        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();

        Assert.Contains(
            EncryptionAlgorithms.KeyManagement.Rsa1_5,
            provider.GetRequiredService<IJsonWebTokenValidator>().EncryptionAlgorithmsSupported);
    }

    [Fact]
    public void AddJsonWebTokens_DefaultAlgorithms_AdvertisedInRegistrationOrder()
    {
        // The creator includes platform algorithms available to an issuer that provides a matching key.
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);

        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();

        string[] platformAlgorithms = System.Security.Cryptography.MLDsa.IsSupported
            ? [SigningAlgorithms.MLDsa44, SigningAlgorithms.MLDsa65, SigningAlgorithms.MLDsa87]
            : [];
        Assert.Equal(
            [
                SigningAlgorithms.None,
                SigningAlgorithms.RS256, SigningAlgorithms.RS384, SigningAlgorithms.RS512,
                SigningAlgorithms.PS256, SigningAlgorithms.PS384, SigningAlgorithms.PS512,
                SigningAlgorithms.ES256, SigningAlgorithms.ES384, SigningAlgorithms.ES512,
                SigningAlgorithms.HS256, SigningAlgorithms.HS384, SigningAlgorithms.HS512,
                ..platformAlgorithms,
            ],
            provider.GetRequiredService<IJsonWebTokenCreator>().SignedResponseAlgorithmsSupported);

        var validator = provider.GetRequiredService<IJsonWebTokenValidator>();
        Assert.Equal(
            [
                EncryptionAlgorithms.KeyManagement.RsaOaep,
                EncryptionAlgorithms.KeyManagement.RsaOaep256,
                EncryptionAlgorithms.KeyManagement.EcdhEs,
                EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW,
                EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW,
                EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW,
                EncryptionAlgorithms.KeyManagement.Aes128Gcmkw,
                EncryptionAlgorithms.KeyManagement.Aes192Gcmkw,
                EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
                EncryptionAlgorithms.KeyManagement.Aes128KW,
                EncryptionAlgorithms.KeyManagement.Aes192KW,
                EncryptionAlgorithms.KeyManagement.Aes256KW,
                EncryptionAlgorithms.KeyManagement.Dir,
            ],
            validator.EncryptionAlgorithmsSupported);
        Assert.Equal(
            [
                EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
                EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384,
                EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512,
                EncryptionAlgorithms.ContentEncryption.Aes128Gcm,
                EncryptionAlgorithms.ContentEncryption.Aes192Gcm,
                EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            ],
            validator.EncryptionMethodsSupported);
    }

    private sealed class HostRsaSigner : ISignatureAlgorithm<RsaJsonWebKey>
    {
        public string Algorithm => SigningAlgorithms.RS256;

        public byte[] Sign(RsaJsonWebKey key, byte[] data) => [];

        public bool Verify(RsaJsonWebKey key, byte[] data, byte[] signature) => false;
    }

    private sealed class HostEllipticCurveSigner : ISignatureAlgorithm<EllipticCurveJsonWebKey>
    {
        public string Algorithm => HostSigningAlgorithm;

        public byte[] Sign(EllipticCurveJsonWebKey key, byte[] data) => [];

        public bool Verify(EllipticCurveJsonWebKey key, byte[] data, byte[] signature) => false;
    }

    private sealed class HostEllipticCurveKeyEncryptor : IKeyManagementAlgorithm<EllipticCurveJsonWebKey>
    {
        public string Algorithm => HostKeyManagementAlgorithm;

        public byte[] EncryptKey(JsonWebTokenHeader header, EllipticCurveJsonWebKey encryptionKey, byte[] keyToEncrypt)
            => [];

        public bool TryDecryptKey(
            JsonWebTokenHeader header,
            EllipticCurveJsonWebKey decryptingKey,
            byte[] encryptedKey,
            [NotNullWhen(true)] out byte[]? decryptedKey)
        {
            decryptedKey = null;
            return false;
        }
    }
}
