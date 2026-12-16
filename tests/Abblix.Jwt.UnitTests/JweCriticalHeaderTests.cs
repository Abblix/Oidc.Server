// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7516 section 4.1.13 applies the JWS crit rules to the outer JWE header. Assertions name crit because
// rewriting that header breaks the AAD, so the token would be refused anyway, for the wrong reason.
public class JweCriticalHeaderTests
{
    private const string IssuerUri = "https://issuer.example.com";
    private const string TestAudience = "test-audience";
    private const string ExtensionName = "my-ext";

    private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
    private static readonly JsonWebKey EncryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);

    private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

    private static IServiceProvider CreateServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    private static async Task<string> IssueJwe()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = IssuerUri,
                Audiences = [TestAudience],
                ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
            },
        };

        var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
        return await creator.IssueAsync(token, SigningKey, EncryptionKey);
    }

    private static async Task<string> IssueJweWithHeader(Action<JsonObject> edit)
    {
        var parts = (await IssueJwe()).Split('.');
        var header = JsonNode.Parse(
            Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0])))!.AsObject();

        edit(header);

        parts[0] = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header.ToJsonString()));
        return string.Join('.', parts);
    }

    private static Task<Result<JsonWebToken, JwtValidationError>> Validate(string jwt)
    {
        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        return validator.ValidateAsync(jwt, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
            ResolveTokenDecryptionKeys = _ => EncryptionKey.ToAsync(),
        });
    }

    private static async Task AssertRejectedForCrit(string jwt)
    {
        var result = await Validate(jwt);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
        Assert.Contains("crit", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UnknownCriticalExtension_Rejected()
    {
        var jwt = await IssueJweWithHeader(header =>
        {
            header[JwtClaimTypes.Critical] = new JsonArray(ExtensionName);
            header[ExtensionName] = "whatever";
        });

        await AssertRejectedForCrit(jwt);
    }

    // RFC 7515 section 4.1.11: "Producers MUST NOT use the empty list".
    [Fact]
    public async Task EmptyCriticalList_Rejected()
    {
        var jwt = await IssueJweWithHeader(header => header[JwtClaimTypes.Critical] = new JsonArray());

        await AssertRejectedForCrit(jwt);
    }

    [Fact]
    public async Task DuplicateCriticalName_Rejected()
    {
        var jwt = await IssueJweWithHeader(header =>
        {
            header[JwtClaimTypes.Critical] = new JsonArray(ExtensionName, ExtensionName);
            header[ExtensionName] = "whatever";
        });

        await AssertRejectedForCrit(jwt);
    }

    [Fact]
    public async Task DanglingCriticalName_Rejected()
    {
        var jwt = await IssueJweWithHeader(header => header[JwtClaimTypes.Critical] = new JsonArray(ExtensionName));

        await AssertRejectedForCrit(jwt);
    }

    // zip is registered for JWE alone (RFC 7516 section 4.1.3): the reserved list is wider than the JWS one.
    [Theory]
    [InlineData(JwtClaimTypes.CompressionAlgorithm)]
    [InlineData(JwtClaimTypes.EphemeralPublicKey)]
    [InlineData(JwtClaimTypes.Pbes2SaltInput)]
    [InlineData(JwtClaimTypes.Algorithm)]
    public async Task RegisteredParameterDeclaredCritical_Rejected(string reservedName)
    {
        var jwt = await IssueJweWithHeader(header =>
        {
            header[JwtClaimTypes.Critical] = new JsonArray(reservedName);
            header[reservedName] = "whatever";
        });

        await AssertRejectedForCrit(jwt);
    }

    // A malformed crit is attacker-supplied input, so it must yield a verdict rather than an exception.
    [Theory]
    [InlineData("42")]
    [InlineData("\"my-ext\"")]
    [InlineData("[\"a\", 42]")]
    [InlineData("{}")]
    public async Task MalformedCritical_RejectedWithoutThrowing(string criticalJson)
    {
        var jwt = await IssueJweWithHeader(header => header[JwtClaimTypes.Critical] = JsonNode.Parse(criticalJson));

        await AssertRejectedForCrit(jwt);
    }

    // The control: an untouched JWE round-trips, so the refusals are about crit and not the rewrite.
    [Fact]
    public async Task JweWithoutCritical_Validates()
    {
        var result = await Validate(await IssueJwe());

        Assert.True(result.TryGetSuccess(out var token));
        Assert.Equal(IssuerUri, token.Payload.Issuer);
    }
}
