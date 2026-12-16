// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

using System.Buffers.Text;

namespace Abblix.Jwt.UnitTests;

public partial class JsonWebTokenValidationTests
{
    // Well-known attacks: OWASP WSTG-SESS-10 "Testing JSON Web Tokens" and the PortSwigger JWT corpus.

    // RS256 to HS256 confusion (CVE-2016-5431 class): the published RSA key used as an HMAC secret, tried in
    // several encodings because vulnerable stacks key the HMAC off different ones.
    [Fact]
    public async Task AlgorithmConfusion_Rs256ForgedAsHs256WithPublicKeyAsHmacSecret_Rejected()
    {
        using var rsa = ((RsaJsonWebKey)SigningKey).ToRsa();
        var publicKeyEncodings = new[]
        {
            rsa.ExportSubjectPublicKeyInfo(),
            Encoding.UTF8.GetBytes(rsa.ExportSubjectPublicKeyInfoPem()),
            rsa.ExportRSAPublicKey(),
        };

        var parameters = CreateValidationParameters(SigningKey);

        foreach (var hmacSecret in publicKeyEncodings)
        {
            var forged = ForgeHs256WithSecret(hmacSecret);

            var error = await ExpectRejectedAsync(forged, parameters);
            Assert.True(
                error.Error is JwtError.InvalidSignature or JwtError.InvalidToken,
                $"RS256->HS256 confusion must fail as a signature/key error, was {error.Error}.");
        }
    }

    // OWASP WSTG-SESS-10 jwk injection: a header key is trusted only under the explicit opt-in
    // (UseEmbeddedVerificationKey, the RFC 9449 DPoP mode).
    [Fact]
    public async Task EmbeddedJwkHeaderKey_IgnoredInDefaultTrustMode_Rejected()
    {
        var token = CreateValidToken();
        token.Header.SetVerificationKey(WrongSigningKey.Sanitize(includePrivateKeys: false));
        var forged = await IssueToken(token, WrongSigningKey);

        await ExpectRejectedAsync(forged, CreateValidationParameters(SigningKey));

        // Positive control: the SAME token validates only under the explicit embedded-key opt-in.
        var embeddedParameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.Default | ValidationOptions.UseEmbeddedVerificationKey,
            ValidateIssuer = _ => Task.FromResult(true),
            ValidateAudience = _ => Task.FromResult(true),
        };
        var accepted = await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>()
            .ValidateAsync(forged, embeddedParameters);
        Assert.True(accepted.TryGetSuccess(out _),
            "The embedded-key opt-in must trust the header jwk - otherwise the default rejection proves nothing.");
    }

    // RFC 7515 section 4.1.3: jwk is the public key, so a symmetric key or a private member is refused.
    [Fact]
    public async Task EmbeddedJwk_CarryingPrivateMembers_IsRefused()
    {
        var token = CreateValidToken();
        token.Header.SetVerificationKey(WrongSigningKey);
        var signed = await IssueToken(token, WrongSigningKey);

        var result = await ValidateEmbeddedAsync(signed);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    [Fact]
    public async Task EmbeddedJwk_ThatIsASymmetricKey_IsRefused()
    {
        var secret = JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS256);
        var token = CreateValidToken();
        token.Header.Algorithm = SigningAlgorithms.HS256;
        token.Header.SetVerificationKey(secret);
        var signed = await IssueToken(token, secret);

        var result = await ValidateEmbeddedAsync(signed);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidHeader, error.Error);
    }

    private static Task<Result<JsonWebToken, JwtValidationError>> ValidateEmbeddedAsync(string jwt)
        => ServiceProvider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(jwt, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.Default | ValidationOptions.UseEmbeddedVerificationKey,
            ValidateIssuer = _ => Task.FromResult(true),
            ValidateAudience = _ => Task.FromResult(true),
        });

    // OWASP WSTG-SESS-10: a key fetched from jku or x5u would be both a signature bypass and an SSRF.
    [Theory]
    [InlineData(JwtClaimTypes.JwkSetUrl)]
    [InlineData(JwtClaimTypes.X509Url)]
    public async Task KeySourceUrlHeaderInjection_NotFetched_Rejected(string headerName)
    {
        var token = CreateValidToken();
        token.Header.Json[headerName] = "https://attacker.example.com/keys";
        var forged = await IssueToken(token, WrongSigningKey);

        await ExpectRejectedAsync(forged, CreateValidationParameters(SigningKey));
    }

    // Every tampered segment fails the same way, by the AEAD or the random CEK of RFC 7516 section 11.5,
    // so there is no oracle.
    [Theory]
    // JWE Encrypted Key
    [InlineData(1)]
    // Initialization Vector
    [InlineData(2)]
    // Ciphertext
    [InlineData(3)]
    // Authentication Tag
    [InlineData(4)]
    public async Task Jwe_TamperedSegment_RejectedUniformly(int segmentIndex)
    {
        var jwe = await IssueToken(CreateValidToken(), SigningKey, encryptionKey);

        var error = await ExpectRejectedAsync(
            TamperSegment(jwe, segmentIndex), CreateValidationParameters(SigningKey, encryptionKey));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    // RFC 7516 section 5.1: the protected header is the AEAD's AAD, so altering it must fail authentication
    // even though the encrypted key and ciphertext are untouched.
    [Fact]
    public async Task Jwe_TamperedProtectedHeaderAad_Rejected()
    {
        var jwe = await IssueToken(CreateValidToken(), SigningKey, encryptionKey);
        var parts = jwe.Split('.');

        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0])))!.AsObject();
        header["injected"] = "value";
        parts[0] = EncodeBase64Url(header.ToJsonString());

        await ExpectRejectedAsync(string.Join('.', parts), CreateValidationParameters(SigningKey, encryptionKey));
    }

    // The inner signature is verified after decryption: a JWE that opens cleanly says nothing of its signer.
    [Fact]
    public async Task NestedJwt_InnerSignatureForged_RejectedAfterDecryption()
    {
        var nested = await IssueToken(CreateValidToken(), WrongSigningKey, encryptionKey);

        await ExpectRejectedAsync(nested, CreateValidationParameters(SigningKey, encryptionKey));
    }

    private static string ForgeHs256WithSecret(byte[] hmacSecret)
    {
        var header = EncodeBase64Url("""{"alg":"HS256","typ":"JWT"}""");
        var exp = ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow().AddHours(1).ToUnixTimeSeconds();
        var payload = EncodeBase64Url(
            $$"""{"iss":"{{IssuerUri}}","aud":"{{TestAudience}}","sub":"attacker","exp":{{exp}}}""");
        var signingInput = $"{header}.{payload}";

        using var hmac = new HMACSHA256(hmacSecret);
        var signature = hmac.ComputeHash(Encoding.UTF8.GetBytes(signingInput));
        return $"{signingInput}.{Base64Url.EncodeToString(signature)}";
    }

    private static string TamperSegment(string jwt, int segmentIndex)
    {
        var parts = jwt.Split('.');
        var bytes = Base64Url.DecodeFromChars(parts[segmentIndex]);
        bytes[0] ^= 0xFF;
        parts[segmentIndex] = Base64Url.EncodeToString(bytes);
        return string.Join('.', parts);
    }

    private static async Task<JwtValidationError> ExpectRejectedAsync(string jwt, ValidationParameters parameters)
    {
        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(jwt, parameters);
        Assert.True(result.TryGetFailure(out var error), "Expected the token to be rejected, but validation succeeded.");
        return error;
    }
}
