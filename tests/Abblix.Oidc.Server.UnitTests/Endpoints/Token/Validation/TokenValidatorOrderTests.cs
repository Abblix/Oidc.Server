// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Reflection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

// Resolving a password grant asks the host to check the end user's credentials, so a refusal the client recovers from
// by retrying comes first, as the DPoP nonce challenge does (RFC 9449 section 8)
public class TokenValidatorOrderTests
{
    [Fact]
    public void TheDPoPProofIsJudgedBeforeTheGrantIsResolved_AndItsBindingAfter()
    {
        var validators = ExtractComposedValidators(
            BuildProvider().GetRequiredService<ITokenContextValidator>());

        var proof = Array.FindIndex(validators, v => v is DPoPTokenEndpointValidator);
        var grant = Array.FindIndex(validators, v => v is AuthorizationGrantValidator);
        var binding = Array.FindIndex(validators, v => v is DPoPBindingValidator);

        Assert.True(proof >= 0 && grant >= 0 && binding >= 0, "each of the three is composed");
        Assert.True(proof < grant, "the proof is judged before the grant is resolved");
        Assert.True(grant < binding, "the binding is compared after the grant is resolved");
    }

    private static ITokenContextValidator[] ExtractComposedValidators(ITokenContextValidator composite)
    {
        // Compose() captures the validators inside the composite's array, so the composed order is read from that
        // array, located by its type rather than by the compiler-generated field name
        var field = composite.GetType()
            .GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            .Single(f => f.FieldType == typeof(ITokenContextValidator[]));

        return (ITokenContextValidator[])field.GetValue(composite)!;
    }

    private static IServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();

        // Host-level prerequisites every real ASP.NET host registers.
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        services.AddOidcServices(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
            options.RequireInitialAccessToken = false;
        });

        return services.BuildServiceProvider();
    }
}
