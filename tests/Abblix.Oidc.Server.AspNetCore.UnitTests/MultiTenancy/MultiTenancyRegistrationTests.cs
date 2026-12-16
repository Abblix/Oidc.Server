// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.RateLimiting;
using System.Threading.Tasks;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public partial class MultiTenancyRegistrationTests
{
    private const string AcmeIssuer = "https://auth.example.com/tenants/acme";

    private static readonly TenantDefinition Acme = new() { Id = "acme", Issuer = new Uri(AcmeIssuer) };

    private static ServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>();

        // The library's own issuer registration, not a stand-in, since it is what AddMultiTenancy has to win over.
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(Acme));

        return services.BuildServiceProvider();
    }

    private static TenantDefinition Entered(IServiceProvider provider)
        => provider.GetRequiredService<ITenantAccessor>().CurrentTenant();

    private static void EnterTenant(IServiceProvider provider, TenantDefinition? tenant)
    {
        var context = new DefaultHttpContext();
        if (tenant is not null)
            context.Features.Set(new TenantContext { Tenant = tenant });

        provider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
    }

    [Fact]
    public void UnderATenant_TheIssuerIsTheOneItDeclares()
    {
        using var provider = BuildProvider();
        EnterTenant(provider, Acme);

        Assert.Equal(AcmeIssuer, provider.GetRequiredService<ITenantAccessor>().CurrentTenant().Issuer.OriginalString);
    }

    public static TheoryData<TenantDefinition, string> TenantsTheServersChecksRefuse => new()
    {
        {
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(AcmeIssuer),
                Clients =
                [
                    new ClientInfo("machine")
                    {
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
                        AllowedGrantTypes = [GrantTypes.ClientCredentials],
                    },
                ],
            },
            $"Client 'machine' may use {GrantTypes.ClientCredentials}"
        },
        {
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(AcmeIssuer),
                DefaultResourceIndicator = new Uri("https://api.acme.example"),
            },
            nameof(TenantDefinition.DefaultResourceIndicator)
        },
        {
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(AcmeIssuer),
                DefaultSecurityProfile = ClientSecurityProfile.Fapi2,
                Clients = [new ClientInfo("public") { TokenEndpointAuthMethod = ClientAuthenticationMethods.None }],
            },
            "Client 'public'"
        },
        {
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(AcmeIssuer),
                Clients = [new ClientInfo("App"), new ClientInfo("app")],
            },
            "2 clients are configured under the id 'App' and 'app'"
        },
        {
            new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(AcmeIssuer),
                Resources = [new ResourceDefinition(new Uri("api", UriKind.Relative))],
            },
            "The resource 'api' must be named by an absolute URI"
        },
    };

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void ATenantsHttpIssuer_IsRefused_UnlessTheServerAllowsHttp(bool allowHttp, bool refused)
    {
        var tenant = new TenantDefinition { Id = "local", Issuer = new Uri("http://localhost:5000/tenants/local") };
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>().Configure(options => options.AllowHttpIssuer = allowHttp);
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(tenant));
        using var provider = services.BuildServiceProvider();

        var read = Record.Exception(() => provider.GetRequiredService<IOptions<OidcOptions>>().Value);

        Assert.Equal(refused, read is OptionsValidationException);
        if (refused)
            Assert.Contains($"Tenant '{tenant.Id}': ", read!.Message, StringComparison.Ordinal);
    }

    // A tenant's mistake is refused at startup, not on the first request that meets it.
    [Theory]
    [MemberData(nameof(TenantsTheServersChecksRefuse))]
    public void ATenantsSettings_AreJudgedAtStartup(TenantDefinition tenant, string mistake)
    {
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>();
        services.AddClientInformation();
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(tenant));
        using var provider = services.BuildServiceProvider();

        var refusal = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);
        Assert.Contains($"Tenant '{tenant.Id}': ", refusal.Message, StringComparison.Ordinal);
        Assert.Contains(mistake, refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void InvalidServerSettings_AndTheTenantListsRefusals_AreReportedTogether()
    {
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>().Configure(options => options.JwtBearer.ClockSkew = TimeSpan.FromSeconds(-1));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<OidcOptions>, ClockSkewValidator>());
        services.AddServerStorage().ServeTenants(options =>
        {
            options.Tenants.Add(Acme);
            options.Tenants.Add(new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com/tenants/other") });
        });
        using var provider = services.BuildServiceProvider();

        var refusal = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);
        Assert.Equal(typeof(OidcOptions), refusal.OptionsType);
        Assert.Contains("The tenant id 'acme' is declared more than once.", refusal.Failures);
        Assert.Contains(refusal.Failures, failure => failure.Contains(nameof(JwtBearerOptions.ClockSkew), StringComparison.Ordinal));
    }

    public static TheoryData<Type, object> HostsOwnRegistries => new()
    {
        { typeof(IClientInfoProvider), Moq.Mock.Of<IClientInfoProvider>() },
        { typeof(IClientInfoManager), Moq.Mock.Of<IClientInfoManager>() },
        { typeof(IScopeManager), Moq.Mock.Of<IScopeManager>() },
        { typeof(IResourceManager), Moq.Mock.Of<IResourceManager>() },
        { typeof(ISubjectTypeConverter), Moq.Mock.Of<ISubjectTypeConverter>() },
        { typeof(IAuthServiceKeysProvider), Moq.Mock.Of<IAuthServiceKeysProvider>() },
    };

    // A registry the host brings is told the tenant of every call, so it can keep each tenant's data apart.
    [Theory]
    [MemberData(nameof(HostsOwnRegistries))]
    public void AHostsOwnRegistry_StartsTheServer(Type service, object registry)
    {
        var services = new ServiceCollection();
        services.AddSingleton(service, registry);
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(Acme));
        using var provider = services.BuildServiceProvider();

        Assert.Single(provider.GetRequiredService<IOptions<OidcOptions>>().Value.Tenants);
        Assert.Same(registry, provider.GetRequiredService(service));
    }

    [Fact]
    public void TheServersOwnComposition_PassesTheStartupCheck()
    {
        using var provider = BuildProvider();

        Assert.Single(provider.GetRequiredService<IOptions<OidcOptions>>().Value.Tenants);
    }

    [Fact]
    public async Task AnEndpointBudgetReplacedAfterTheServer_IsRefusedAtStartup()
    {
        var services = new ServiceCollection().AddServerStorage().AddIntrospection();
        services.ServeTenants(options => options.Tenants.Add(Acme));
        services.AddKeyedSingleton(
            CallerRateLimiters.Introspection,
            PartitionedRateLimiter.Create<(string ClientId, string? Source), string>(
                resource => RateLimitPartition.GetNoLimiter(resource.ClientId)));
        using var provider = services.BuildServiceProvider();

        Assert.Contains(CallerRateLimiters.Introspection, await HostStartup.RefusalAsync(provider), StringComparison.Ordinal);
    }

    // A single instance would hand every tenant the same budget.
    [Fact]
    public async Task ALimiterForOneTenantsBudgetThatIsOneInstance_IsRefusedAtStartup()
    {
        var services = new ServiceCollection().AddServerStorage();
        services.ServeTenants(options => options.Tenants.Add(Acme));
        services.AddKeyedSingleton(
            TenantServiceKeys.PerTenant(CallerRateLimiters.AuthenticationFailures),
            PartitionedRateLimiter.Create<string, string>(address => RateLimitPartition.GetNoLimiter(address)));
        using var provider = services.BuildServiceProvider();

        Assert.Contains(
            CallerRateLimiters.AuthenticationFailures,
            await HostStartup.RefusalAsync(provider),
            StringComparison.Ordinal);
    }

    // With no store to add one to, a server declaring no tenant could serve no request.
    [Fact]
    public async Task NoTenantDeclared_AndNoStoreToAddOneTo_RefusesTheStart()
    {
        var services = new ServiceCollection().AddServerStorage();
        services.ServeTenants(_ => { });
        using var provider = services.BuildServiceProvider();

        Assert.Contains(nameof(OidcOptions.Tenants), await HostStartup.RefusalAsync(provider), StringComparison.Ordinal);
    }

    // A tenant store writer beside the tenants of the settings writes where the server never reads.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWriterBesideTheTenantsOfTheSettings_RefusesTheStart(bool writerCannotBeBuilt)
    {
        var services = new ServiceCollection().AddServerStorage();
        services.ServeTenants(options => options.Tenants.Add(Acme));
        if (writerCannotBeBuilt)
            services.AddSingleton<ITenantStoreWriter>(_ => throw new InvalidOperationException("The store is not reachable."));
        else
            services.AddSingleton(new Mock<ITenantStoreWriter>().Object);
        using var provider = services.BuildServiceProvider();

        Assert.Contains(nameof(ITenantStoreWriter), await HostStartup.RefusalAsync(provider), StringComparison.Ordinal);
    }

    // With a store of the host's own, tenants arrive while the server runs.
    [Fact]
    public async Task NoTenantDeclared_WithAStoreToAddThemTo_Starts()
    {
        using var provider = new ServiceCollection().AddServerStorage().ServeTenants().BuildServiceProvider();

        await HostStartup.StartingAsync(provider);
    }

    // Answering with the host's issuer and settings would mint tokens every tenant on it accepts.
    [Fact]
    public void WithoutATenant_TheTenantIsRefused()
    {
        using var provider = BuildProvider();
        EnterTenant(provider, null);

        var tenantAccessor = provider.GetRequiredService<ITenantAccessor>();

        Assert.Throws<InvalidOperationException>(() => tenantAccessor.CurrentTenant());
    }

    [Fact]
    public void UnderATenant_TheSettingsAreTheOnesItDeclares()
    {
        var acme = new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri(AcmeIssuer),
            Resources = [new ResourceDefinition(new Uri("https://api.example.com"))],
        };
        var services = new ServiceCollection();
        services.AddOptions<OidcOptions>();
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(acme));
        using var provider = services.BuildServiceProvider();
        EnterTenant(provider, acme);

        Assert.Same(acme.Resources, provider.GetRequiredService<ITenantAccessor>().CurrentTenant().Resources);
    }

    [Fact]
    public void EachTenant_KeepsAValueOfItsOwn_AndNoTenantGetsNone()
    {
        using var provider = BuildProvider();
        var local = provider.GetRequiredService<IIssuerLocal<object>>();
        var globex = new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/tenants/globex") };

        EnterTenant(provider, Acme);
        var acmeValue = local.GetOrCreate(Entered(provider), null, () => new object());
        Assert.Same(acmeValue, local.GetOrCreate(Entered(provider), null, () => new object()));

        EnterTenant(provider, globex);
        Assert.NotSame(acmeValue, local.GetOrCreate(Entered(provider), null, () => new object()));

        EnterTenant(provider, null);
        var refusal = Assert.Throws<InvalidOperationException>(() => local.GetOrCreate(Entered(provider), null, () => new object()));
        Assert.Contains("outside any tenant", refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ATenantCreatedAgainUnderAnId_BuildsValuesOfItsOwn()
    {
        using var provider = BuildProvider();
        var local = provider.GetRequiredService<IIssuerLocal<object>>();
        static TenantDefinition Acme(string generation)
            => new() { Id = "acme", Issuer = new Uri(AcmeIssuer), Generation = generation };

        EnterTenant(provider, Acme("1"));
        var former = local.GetOrCreate(Entered(provider), null, () => new object());

        EnterTenant(provider, Acme("2"));
        Assert.NotSame(former, local.GetOrCreate(Entered(provider), null, () => new object()));
    }

    // The generation keeps a recreated tenant from its predecessor's keys; a tenant of the settings keeps the
    // partition named by its id alone.
    [Fact]
    public async Task TheKeyRing_KeepsAPartitionForEachCreationOfATenant()
    {
        using var provider = MintingKeys(
            Acme,
            new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/tenants/globex"), Generation = "2" });

        await provider.GetRequiredService<StoreTenantCatalog>().RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["acme", "globex~2"], provider.GetRequiredService<IKeyRingPartitions>().Kept.Order());
    }

    // A generation names the tenant's data and keys, so one holding what a store may refuse is refused.
    [Fact]
    public void AGenerationHoldingWhatAStoreMayRefuse_IsRefusedAtStartup()
    {
        using var provider = KeysFromSettings(new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri(AcmeIssuer),
            Generation = "a.b",
            SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        });

        var refusal = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);
        Assert.Contains("The generation 'a.b' of tenant 'acme'", refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheCatalog_FindsATenantByIdExactly_AndByItsIssuersAddress()
    {
        var services = new ServiceCollection();
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(Acme));
        await using var provider = services.BuildServiceProvider();
        var catalog = provider.GetRequiredService<ITenantCatalog>();
        var cancellationToken = TestContext.Current.CancellationToken;

        Assert.Equal("acme", (await catalog.FindByIdAsync("acme", cancellationToken))?.Id);
        Assert.Null(await catalog.FindByIdAsync("ACME", cancellationToken));
        Assert.Equal("acme",
            (await catalog.FindByAddressAsync("AUTH.example.com.", "/tenants/acme/connect/token", cancellationToken))?.Id);
        Assert.Null(await catalog.FindByAddressAsync("auth.example.com", "/connect/token", cancellationToken));
    }

    // Missing resolution looks like a request naming no tenant: every OpenID endpoint answers 404, so the log
    // names the missing call.
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task ARefusalWithoutResolution_IsLogged_AndOneAfterIt_IsNot(bool resolutionRan, bool logged)
    {
        var logs = new EventRecorder();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(logs);
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(Acme));
        await using var provider = services.BuildServiceProvider();

        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Host = new HostString("other.example.com");
        provider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;

        var unmet = false;
        RequestDelegate endpoint = httpContext =>
        {
            unmet = TenantRequirement.IsUnmet(httpContext);
            return Task.CompletedTask;
        };

        if (resolutionRan)
            await new TenantResolutionMiddleware(endpoint, provider.GetRequiredService<ITenantCatalog>()).InvokeAsync(context);
        else
            await endpoint(context);

        Assert.True(unmet);
        Assert.Equal(logged, logs.EventIds.Contains(LogEvents.MultiTenancy.ResolutionNotInPipeline));
    }

    // A lone-tenant server needs no UseMultiTenancy() call, so a request reaching no tenant is not logged for it.
    [Theory]
    [InlineData("/x")]
    [InlineData("")]
    public async Task ALoneTenantNotReached_IsNotLoggedAsAMissingCall(string pathBase)
    {
        var logs = new EventRecorder();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(logs);
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com") }));
        await using var provider = services.BuildServiceProvider();

        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Host = new HostString("auth.example.com");
        context.Request.PathBase = new PathString(pathBase);
        provider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;

        Assert.True(TenantRequirement.IsUnmet(context));
        Assert.DoesNotContain(LogEvents.MultiTenancy.ResolutionNotInPipeline, logs.EventIds);
    }

    [Fact]
    public async Task ALoneTenantStillLoading_IsWaitedFor_ThenReached()
    {
        var preparation = new HeldPreparation();
        var services = new ServiceCollection();
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com") }));
        services.AddSingleton<ITenantOpening>(preparation);
        await using var provider = services.BuildServiceProvider();

        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Host = new HostString("auth.example.com");
        provider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;

        var wait = TenantLoad.AwaitAsync(context).AsTask();
        Assert.False(wait.IsCompleted);
        await preparation.Started.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        preparation.Proceed.SetResult();
        await wait;
        Assert.False(TenantRequirement.IsUnmet(context));
    }

    [Fact]
    public async Task AHostsOwnTenantAccessor_IsNotHeldByTheLoad()
    {
        var preparation = new HeldPreparation();
        var services = new ServiceCollection();
        services.AddSingleton<ITenantAccessor>(new NoTenantAccessor());
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com") }));
        services.AddSingleton<ITenantOpening>(preparation);
        await using var provider = services.BuildServiceProvider();

        Assert.True(TenantLoad.AwaitAsync(new DefaultHttpContext { RequestServices = provider }).IsCompleted);
    }

    private sealed class HeldPreparation : ITenantOpening
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Proceed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<IReadOnlyDictionary<string, Exception>> OpenAsync(
            IReadOnlyCollection<TenantDefinition> tenants,
            CancellationToken cancellationToken)
        {
            Started.TrySetResult();
            await Proceed.Task;
            return new Dictionary<string, Exception>();
        }
    }

    private sealed class NoTenantAccessor : ITenantAccessor
    {
        public TenantContext? Current => null;
    }

    private sealed class EventRecorder : ILoggerFactory, ILogger
    {
        public List<int> EventIds { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public void AddProvider(ILoggerProvider provider)
        {
        }

        public void Dispose()
        {
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
            => EventIds.Add(eventId.Id);
    }

    [Fact]
    public void TheTenantRequirement_HoldsForARequestNamingNoTenant()
    {
        using var multiTenant = BuildProvider();

        EnterTenant(multiTenant, null);
        Assert.True(TenantRequirement.IsUnmet(new DefaultHttpContext { RequestServices = multiTenant }));

        EnterTenant(multiTenant, Acme);
        Assert.False(TenantRequirement.IsUnmet(new DefaultHttpContext { RequestServices = multiTenant }));
    }

    // A host resolving tenants its own way sets nothing on the request, so the accessor is asked everywhere.
    [Fact]
    public void AHostsOwnTenantAccessor_IsWhatEveryQuestionAsks()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ITenantAccessor>(new FixedTenantAccessor(Acme));
        services.AddServerStorage().ServeTenants(options => options.Tenants.Add(Acme));
        using var provider = services.BuildServiceProvider();

        var context = new DefaultHttpContext { RequestServices = provider };

        Assert.False(TenantRequirement.IsUnmet(context));
        Assert.Same(Acme, TenantRequirement.CurrentTenant(context)?.Tenant);
        Assert.Equal(AcmeIssuer, provider.GetRequiredService<ITenantAccessor>().CurrentTenant().Issuer.OriginalString);
    }

    private sealed class FixedTenantAccessor(TenantDefinition tenant) : ITenantAccessor
    {
        public TenantContext Current { get; } = new() { Tenant = tenant };
    }
}
