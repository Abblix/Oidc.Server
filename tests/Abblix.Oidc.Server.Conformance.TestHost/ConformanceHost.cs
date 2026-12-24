// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.UserInfo;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// The host runs on the suite's Docker network: the suite reaches it by one name, and it reaches the suite by
// the name the suite writes into every URL it hands out.
public static class ConformanceHost
{
    public static async Task ConfigureAsync(
        WebApplicationBuilder builder,
        Action<Action<OidcOptions>> addOidcServices)
    {
        var settings = builder.Configuration.GetSection("Conformance");
        var issuer = new Uri(Required(settings, "Issuer"));
        var suite = new Uri(Required(settings, "SuiteBaseUrl"));
        var mtlsBase = new Uri(Required(settings, "MtlsBaseUrl"));
        var userEmail = Required(settings, "UserEmail");
        // The password is in no settings file: the run script makes a fresh one for every run and hands it over
        // through the environment (Conformance__UserPassword)
        var user = new ConformanceUser(userEmail, Required(settings, "UserPassword"));

        builder.WebHost.ListenForSuite(issuer, mtlsBase);

        var services = builder.Services;
        services.AddSingleton(user);
        services.AddSingleton<IUserInfoProvider>(user);
        services.AddScoped<EndSessionPages>();

        // The certified profiles include the Implicit and Hybrid ones, whose response types are off unless a host asks
        services.EnableImplicitFlow();
        services.AddDynamicClientRegistration();
        services.AddRevocation();
        services.AddIntrospection();
        services.AddCheckSession();

        // The suite's sector identifier modules run only against a server advertising pairwise subjects
        services.AddPairwiseSubjectIdentifiers(
            new PairwiseSubjectSettings { Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) });

        var fapiFamilies = FapiPlanFamily.All
            .Select(family => family.Declare(issuer, mtlsBase, suite))
            .ToArray();

        if (settings["PlanConfigurations"] is { Length: > 0 } planConfigurations)
        {
            await PlanConfigurationFiles.WriteAsync(
                planConfigurations, fapiFamilies.SelectMany(declared => declared.PlanConfigurations));
        }

        var clients = fapiFamilies.SelectMany(declared => declared.Clients).ToArray();
        addOidcServices(options => ConformanceServer.Configure(options, issuer, mtlsBase, clients));

        services.Decorate<IClientInfoManager, PkceOptionalForRegisteredClients>();

        services.Decorate<IAuthServiceKeysProvider, RotatingSigningKeys>();

        // The sign-in button is the user's agreement to every request, one asking prompt=consent included, so the host
        // needs no consent page
        services.Replace(ServiceDescriptor.Singleton<IUserConsentsProvider, NullConsentService>());
        services.Decorate<IAuthorizationRequestProcessor, RefusedAuthorizations>();

        // The suite's key sets, request objects and logout endpoints sit at a private address on this network:
        // name that one destination instead of lifting the refusal.
        services.Configure<SecureHttpFetchOptions>(fetch => fetch.AllowedDestinations = [suite]);
        services.TrustSuiteCertificate(suite.Host);

        services.AddAuthentication().AddCookie();
        services.AddAuthorization();
        services.AddCors();
        services.AddMemoryCache();
        services.AddDistributedMemoryCache();
        services.AddHttpContextAccessor();
    }

    private static string Required(IConfiguration section, string key)
        => section[key] ?? throw new InvalidOperationException($"Conformance:{key} is not set");
}
