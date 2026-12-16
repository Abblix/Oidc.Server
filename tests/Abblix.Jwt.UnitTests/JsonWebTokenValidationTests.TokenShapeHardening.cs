// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

using System.Buffers.Text;

namespace Abblix.Jwt.UnitTests;

public partial class JsonWebTokenValidationTests
{
    // RFC 7515 section 7.1 and RFC 7516 section 9: any part count but 3 or 5 is malformed, never mis-routed.

    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    [InlineData(7)]
    public async Task MalformedJwt_WithUnsupportedSegmentCount_FailsAsMalformed(int segments)
    {
        var jwt = string.Join('.', Enumerable.Repeat("AAAA", segments));

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    // The validator must not strip the trailing part and trust the valid three-part prefix.
    [Fact]
    public async Task SignedJws_WithAppendedSegment_RejectedAsMalformed()
    {
        var signedJwt = await IssueToken(CreateValidToken(), SigningKey);
        var tampered = signedJwt + ".injected";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(tampered, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    // Padded to five parts it is routed to decryption, and the signed JWS inside must not be trusted.
    [Fact]
    public async Task SignedJws_PaddedToFiveSegments_RoutedToJweAndRejected()
    {
        var signedJwt = await IssueToken(CreateValidToken(), SigningKey);
        var tampered = signedJwt + ".injected.tag";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey, encryptionKey);

        var result = await validator.ValidateAsync(tampered, parameters);

        Assert.True(result.TryGetFailure(out _),
            "A signed JWS padded to 5 segments must be rejected on the JWE path, not accepted as its inner JWS.");
    }

    // RFC 7515 section 4.1.1 makes alg REQUIRED; a header without it is never an implicit unsigned token.
    [Theory]
    [InlineData("""{"typ":"JWT"}""")]
    [InlineData("{}")]
    public async Task Jws_WithNoAlgInHeader_RejectedAsInvalidAlgorithm(string headerJson)
    {
        var header = EncodeBase64Url(headerJson);
        var payload = EncodeBase64Url($$"""{"iss":"{{IssuerUri}}","aud":"{{TestAudience}}","sub":"test-user"}""");
        var jwt = $"{header}.{payload}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
    }

    // RFC 8725 section 3.1: a captured payload is not trusted because it was relabelled unsigned.
    [Fact]
    public async Task SignedJws_AlgStrippedToNone_RejectedWhenSigningRequired()
    {
        var signedJwt = await IssueToken(CreateValidToken(), SigningKey);
        var parts = signedJwt.Split('.');

        var strippedHeader = EncodeBase64Url(NoneAlgHeaderJson);
        var downgraded = $"{strippedHeader}.{parts[1]}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(downgraded, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
    }

    // RFC 8725 section 2.1: the rewrite stays valid JSON, so the token reaches the signature check rather
    // than being refused as malformed.
    [Fact]
    public async Task SignedJws_WithTamperedPayload_RejectedAsInvalidSignature()
    {
        var signedJwt = await IssueToken(CreateValidToken(), SigningKey);
        var parts = signedJwt.Split('.');

        var originalPayload = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[1]));
        var tamperedPayload = originalPayload.Replace("test-user", "attacker");
        // Guard: the claim we rewrite is actually present.
        Assert.NotEqual(originalPayload, tamperedPayload);
        var tampered = $"{parts[0]}.{EncodeBase64Url(tamperedPayload)}.{parts[2]}";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(tampered, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidSignature, error.Error);
    }
    // RFC 7515 sections 2 and 5.2 forbid padding and whitespace in a part, even where a lenient decoder
    // would read the very octets that were signed.
    [Theory]
    [MemberData(nameof(ExtraCharacters))]
    public async Task SignedJws_WithAPartCarryingExtraCharacters_IsMalformed(int part, string extra)
    {
        var parts = (await IssueToken(CreateValidToken(), SigningKey)).Split('.');
        parts[part] = WithExtra(parts[part], extra);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(string.Join('.', parts), CreateValidationParameters(SigningKey));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    // RFC 7516 section 5.2 step 2: a part with extra characters is refused as decoded, before any key is read.
    [Theory]
    [MemberData(nameof(ExtraCharactersInJwe))]
    public async Task EncryptedJwe_WithAPartCarryingExtraCharacters_IsRefused(int part, string extra)
    {
        var parts = (await IssueToken(CreateValidToken(), SigningKey, encryptionKey)).Split('.');
        parts[part] = WithExtra(parts[part], extra);
        var keysRead = 0;
        var parameters = CreateValidationParameters(SigningKey, encryptionKey);
        parameters.ResolveTokenDecryptionKeys = _ => new[] { encryptionKey }.ToAsyncEnumerable().Select(key =>
        {
            keysRead++;
            return key;
        });

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(string.Join('.', parts), parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Equal(0, keysRead);
    }

    [Fact]
    public async Task EncryptedJwe_WithEveryPartInTheBase64UrlAlphabet_Validates()
    {
        var jwt = await IssueToken(CreateValidToken(), SigningKey, encryptionKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(jwt, CreateValidationParameters(SigningKey, encryptionKey));

        Assert.True(result.TryGetSuccess(out _));
    }

    private static readonly string[] Extras = ["=", "==", " ", "\t", "\n", "\r\n", "+", "/"];

    public static TheoryData<int, string> ExtraCharacters => Combine(3);

    public static TheoryData<int, string> ExtraCharactersInJwe => Combine(5);

    private static TheoryData<int, string> Combine(int partCount)
    {
        var data = new TheoryData<int, string>();
        for (var part = 0; part < partCount; part++)
        {
            foreach (var extra in Extras)
                data.Add(part, extra);
        }
        return data;
    }

    // Other than padding, it goes in the middle, where a decoder skipping whitespace would join the halves.
    private static string WithExtra(string part, string extra)
        => extra.StartsWith('=') ? part + extra : part.Insert(part.Length / 2, extra);
}
