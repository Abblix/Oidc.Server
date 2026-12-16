// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

internal static class ClientSecretJwtAssertion
{
    private static readonly IServiceProvider JwtServices = BuildJwtServices();

    private static ServiceProvider BuildJwtServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    public static Task<string> IssueAsync(params string[] audiences)
        => IssueAsAsync(TestConstants.ClientSecretJwtClientId, audiences);

    // clientId has to share the secret of TestConstants.ClientSecretJwtClientId.
    public static Task<string> IssueAsAsync(string clientId, params string[] audiences)
        => IssueWithSecretAsync(clientId, TestConstants.ClientSecretJwtSecret, audiences);

    // The client_secret_jwt assertion of OpenID Connect Core 1.0 section 9.
    public static Task<string> IssueWithSecretAsync(string clientId, string secret, params string[] audiences)
    {
        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.HS256, Type = JsonWebTokenTypes.ClientAuthentication },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Issuer = clientId,
                Subject = clientId,
                Audiences = audiences,
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(1),
            },
        };
        var key = new OctetJsonWebKey
        {
            Algorithm = SigningAlgorithms.HS256,
            KeyValue = Encoding.UTF8.GetBytes(secret),
        };

        return JwtServices.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
    }

    // The private_key_jwt assertion of OpenID Connect Core 1.0 section 9
    public static Task<string> IssueWithKeyAsync(string clientId, JsonWebKey key, params string[] audiences)
    {
        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = key.Algorithm, Type = JsonWebTokenTypes.ClientAuthentication },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Issuer = clientId,
                Subject = clientId,
                Audiences = audiences,
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(1),
            },
        };

        return JwtServices.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
    }
}
