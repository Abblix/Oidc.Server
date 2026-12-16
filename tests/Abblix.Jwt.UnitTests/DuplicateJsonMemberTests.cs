// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7515 and RFC 7519 section 4 let a recipient reject duplicate names or keep the last one.
// A lazy parser does neither: it succeeds, then throws from whichever property is read first.
public class DuplicateJsonMemberTests
{
    private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

    private static IServiceProvider CreateServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    private static string EncodeBase64Url(string input)
        => Base64Url.EncodeToString(System.Text.Encoding.UTF8.GetBytes(input));

    private static Task<Result<JsonWebToken, JwtValidationError>> Validate(string headerJson, string payloadJson)
    {
        var jwt = $"{EncodeBase64Url(headerJson)}.{EncodeBase64Url(payloadJson)}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
            ResolveTokenDecryptionKeys = _ => AsyncEnumerable.Empty<JsonWebKey>(),
            Options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens
                & ~ValidationOptions.ValidateLifetime,
        };

        return validator.ValidateAsync(jwt, parameters);
    }

    private const string ValidPayload = """{"iss":"https://issuer.example.com","aud":"a","sub":"user"}""";

    [Fact]
    public async Task DuplicateClaimName_FailsValidation_WithoutThrowing()
    {
        var result = await Validate(
            """{"alg":"none","typ":"JWT"}""",
            """{"iss":"https://good.example.com","aud":"a","sub":"user","iss":"https://evil.example.com"}""");

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    [Fact]
    public async Task DuplicateHeaderParameter_FailsValidation_WithoutThrowing()
    {
        var result = await Validate(
            """{"alg":"none","typ":"JWT","alg":"RS256"}""",
            ValidPayload);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    // Nothing in validation reads a nested claim, so its duplicate would surface only in the consumer.
    [Fact]
    public async Task DuplicateMemberInsideStructuredClaim_FailsValidation_WithoutThrowing()
    {
        var result = await Validate(
            """{"alg":"none","typ":"JWT"}""",
            """{"iss":"https://issuer.example.com","aud":"a","sub":"user","cnf":{"jkt":"AAA","jkt":"BBB"}}""");

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    // RFC 7516 section 5.2 step 4: a JOSE header with duplicate names is refused before any key is tried.
    [Theory]
    [InlineData("""{"alg":"dir","enc":"A128GCM","enc":"A256GCM"}""")]
    [InlineData("""{"alg":"ECDH-ES","enc":"A128GCM","epk":{"kty":"EC","crv":"P-256","x":"AAA","x":"BBB","y":"CCC"}}""")]
    public async Task DuplicateJweHeaderParameter_FailsValidation_WithoutThrowing(string headerJson)
    {
        var jwe = $"{EncodeBase64Url(headerJson)}..AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA";
        var decryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        var keysRead = 0;

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(jwe, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
            ResolveTokenDecryptionKeys = _ => new[] { decryptionKey }.ToAsyncEnumerable().Select(key =>
            {
                keysRead++;
                return key;
            }),
        });

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Equal(0, keysRead);
    }

    // The control: the same shapes without duplicates validate, so the guard rejects repetition alone.
    [Fact]
    public async Task NoDuplicates_StillValidates()
    {
        var result = await Validate(
            """{"alg":"none","typ":"JWT"}""",
            """{"iss":"https://issuer.example.com","aud":"a","sub":"user","cnf":{"jkt":"AAA"}}""");

        Assert.True(result.TryGetSuccess(out var token));
        Assert.Equal("user", token.Payload.Subject);
    }
}
