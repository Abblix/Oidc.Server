// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientIdMetadataDocuments;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Consents;

// With consent granted to everyone, an open registration would get a user's tokens without asking the user.
public class ConsentForUntrustedClientsTests
{
    public enum Consent
    {
        None,

        GrantedBefore,

        GrantedAfter,

        HostsAfterGranted,

        HostsBeforeGranted,

        GrantedDecorated,
    }

    public enum Way
    {
        MetadataDocument,
        DynamicRegistration,
    }

    [Theory]
    [InlineData(Way.MetadataDocument, Consent.GrantedBefore, true, false)]
    [InlineData(Way.MetadataDocument, Consent.GrantedAfter, true, false)]
    [InlineData(Way.MetadataDocument, Consent.GrantedBefore, false, true)]
    [InlineData(Way.MetadataDocument, Consent.GrantedAfter, false, true)]
    [InlineData(Way.MetadataDocument, Consent.HostsAfterGranted, true, true)]
    [InlineData(Way.MetadataDocument, Consent.HostsBeforeGranted, true, true)]
    [InlineData(Way.MetadataDocument, Consent.None, true, true)]
    [InlineData(Way.MetadataDocument, Consent.GrantedDecorated, true, true)]
    [InlineData(Way.DynamicRegistration, Consent.GrantedBefore, true, false)]
    [InlineData(Way.DynamicRegistration, Consent.GrantedAfter, true, false)]
    [InlineData(Way.DynamicRegistration, Consent.GrantedBefore, false, true)]
    [InlineData(Way.DynamicRegistration, Consent.HostsAfterGranted, true, true)]
    [InlineData(Way.DynamicRegistration, Consent.HostsBeforeGranted, true, true)]
    [InlineData(Way.DynamicRegistration, Consent.None, true, true)]
    [InlineData(Way.DynamicRegistration, Consent.GrantedDecorated, true, true)]
    public async Task AHostGrantingEveryClientEverything_StartsOnlyWhenNoUntrustedClientGetsIn(
        Way way,
        Consent consent,
        bool open,
        bool starts)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecureHttpFetch();
        services.AddSingleton(Mock.Of<IClientInfoProvider>());
        services.Configure<OidcOptions>(options =>
        {
            if (!open)
                options.ClientIdMetadataDocuments = options.ClientIdMetadataDocuments with { AllowedClientIdPrefixes = ["https://apps.example.com/"] };

            options.RequireInitialAccessToken = !open;
        });

        switch (consent)
        {
            case Consent.None:
                Register(services, way);
                break;

            case Consent.GrantedBefore:
                services.AddConsentGrantedForEveryClient();
                Register(services, way);
                break;

            case Consent.GrantedAfter:
                Register(services, way);
                services.AddConsentGrantedForEveryClient();
                break;

            case Consent.HostsAfterGranted:
                services.AddConsentGrantedForEveryClient();
                Register(services, way);
                services.AddSingleton(Mock.Of<IUserConsentsProvider>());
                break;

            case Consent.HostsBeforeGranted:
                services.AddSingleton(Mock.Of<IUserConsentsProvider>());
                services.AddConsentGrantedForEveryClient();
                Register(services, way);
                break;

            case Consent.GrantedDecorated:
                services.AddConsentGrantedForEveryClient();
                Register(services, way);
                services.Decorate<IUserConsentsProvider, HostsDecorator>();
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(consent), consent, null);
        }

        // Read as the host starts, so a check that is not run at startup does not count
        await using var provider = services.BuildServiceProvider();
        var start = () => provider.GetRequiredService<IAsyncStartupValidator>().ValidateAsync(TestContext.Current.CancellationToken);

        if (starts)
        {
            await start();
        }
        else
        {
            var refusal = await Assert.ThrowsAsync<OptionsValidationException>(start);
            Assert.Equal([MessageOf(way)], refusal.Failures);
        }
    }

    [Fact]
    public async Task RegistrationRequiringATrustedSoftwareStatement_IsNoOpenRegistration()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecureHttpFetch();
        services.AddSingleton(Mock.Of<IClientInfoProvider>());
        services.Configure<OidcOptions>(options =>
        {
            options.RequireInitialAccessToken = false;
            options.SoftwareStatement.RequireSoftwareStatement = true;
            options.SoftwareStatement.TrustedIssuers =
            [
                new TrustedIssuer
                {
                    Issuer = "https://statements.example.com",
                    JwksUri = new Uri("https://statements.example.com/jwks"),
                },
            ];
        });
        services.AddConsentGrantedForEveryClient();
        Register(services, Way.DynamicRegistration);

        await using var provider = services.BuildServiceProvider();
        await provider.GetRequiredService<IAsyncStartupValidator>().ValidateAsync(TestContext.Current.CancellationToken);
    }

    private static string MessageOf(Way way) => way switch
    {
        Way.MetadataDocument => ConsentForUntrustedClients.AnyUrlMessage,
        Way.DynamicRegistration => ConsentForUntrustedClients.AnyRegistrantMessage,
        _ => throw new ArgumentOutOfRangeException(nameof(way), way, null),
    };

    private static void Register(IServiceCollection services, Way way)
    {
        switch (way)
        {
            case Way.MetadataDocument:
                new Registered(services).AddClientIdMetadataDocuments();
                break;

            case Way.DynamicRegistration:
                services.AddDynamicClientRegistration();
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(way), way, null);
        }
    }

    private sealed class HostsDecorator(IUserConsentsProvider inner) : IUserConsentsProvider
    {
        public Task<UserConsents> GetUserConsentsAsync(
            TenantDefinition tenant, ValidAuthorizationRequest request, AuthSession authSession)
            => inner.GetUserConsentsAsync(tenant, request, authSession);
    }

    private sealed class Registered(IServiceCollection services) : IOidcServerBuilder
    {
        public IServiceCollection Services => services;
    }
}
