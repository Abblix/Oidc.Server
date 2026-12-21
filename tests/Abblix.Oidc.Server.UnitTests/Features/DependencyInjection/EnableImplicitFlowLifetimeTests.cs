// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DependencyInjection;

// A host validating scopes, the ASP.NET Core default in Development, fails at startup on a captive dependency
public class EnableImplicitFlowLifetimeTests
{
    [Fact]
    public void BuildServiceProvider_WithImplicitFlowAndScopeValidation_DoesNotThrow()
    {
        var services = new ServiceCollection();

        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        // Stand-ins for what a real host supplies, so ValidateOnBuild judges lifetimes, not missing registrations
        services.AddSingleton(Mock.Of<IParameterValidator>());
        services.AddSingleton(Mock.Of<IRequestInfoProvider>());
        services.AddSingleton(Mock.Of<IAuthSessionService>());
        services.AddHttpContextAccessor();

        // AddOidcCore, not AddOidcServices: only a real web host satisfies the MVC controllers under ValidateOnBuild
        services.AddOidcCore(opts =>
        {
            opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
        });

        services.EnableImplicitFlow();

        // ValidateOnBuild surfaces a captive dependency (a singleton consuming a scoped service)
        // at build time, exactly as a host configured with scope validation would.
        var exception = Record.Exception(() =>
            services.BuildServiceProvider(new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }));

        Assert.Null(exception);
    }
}
