// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

// RFC 7518 section 3.2: an HS256 key is at least 32 bytes, so a default client secret must be that long to sign a
// client_secret_jwt assertion
public class ClientSecretHmacKeyLengthTests
{
    private static readonly IServiceProvider Jwt = BuildJwtServices();

    private static IServiceProvider BuildJwtServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    [Fact]
    public void DefaultSecret_UsableAsHs256Key()
    {
        var secret = new ClientSecretGenerator().GenerateClientSecret(new ClientSecretOptions().Length);
        Assert.True(
            Encoding.UTF8.GetBytes(secret).Length >= 32,
            $"Default client secret is {Encoding.UTF8.GetBytes(secret).Length} bytes, below the 32-byte HS256 key floor.");
    }

    [Fact]
    public async Task DefaultSecret_SignsAndVerifiesHs256Assertion()
    {
        var secret = new ClientSecretGenerator().GenerateClientSecret(new ClientSecretOptions().Length);
        var key = new OctetJsonWebKey
        {
            Algorithm = SigningAlgorithms.HS256,
            KeyValue = Encoding.UTF8.GetBytes(secret),
        };

        var issuedAt = TimeProvider.System.GetUtcNow();
        var assertion = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.HS256 },
            Payload =
            {
                JwtId = System.Guid.NewGuid().ToString("N"),
                Issuer = "client-a",
                Subject = "client-a",
                Audiences = ["https://auth.example.com"],
                IssuedAt = issuedAt,
                NotBefore = issuedAt,
                ExpiresAt = issuedAt + System.TimeSpan.FromMinutes(5),
            },
        };

        var creator = Jwt.GetRequiredService<IJsonWebTokenCreator>();
        var jws = await creator.IssueAsync(assertion, key);

        var validator = Jwt.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(jws, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.RequireValidSignedTokens,
            ResolveIssuerSigningKeys = _ => ((JsonWebKey)key).ToAsync(),
        });

        Assert.True(result.TryGetSuccess(out _),
            result.TryGetFailure(out var error) ? error.ErrorDescription : "Validation failed");
    }
}
