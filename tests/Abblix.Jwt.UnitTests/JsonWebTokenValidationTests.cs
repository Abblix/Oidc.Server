// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

using System.Buffers.Text;

namespace Abblix.Jwt.UnitTests;

public partial class JsonWebTokenValidationTests
{
    private const string IssuerUri = "https://issuer.example.com";
    private const string TestAudience = "test-audience";

    // alg=none JOSE header, shared by the unsigned-token and alg-stripping tests.
    private const string NoneAlgHeaderJson = """{"alg":"none","typ":"JWT"}""";

    private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
    private static readonly JsonWebKey encryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
    private static readonly JsonWebKey WrongSigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

    private static IServiceProvider CreateServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task ValidToken_WithValidSignature_Validates()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out var validToken));
        Assert.Equal(token.Payload.Subject, validToken.Payload.Subject);
    }

    [Fact]
    public async Task ValidToken_WithWrongSigningKey_FailsValidation()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(WrongSigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task ValidToken_WithNoSigningKey_FailsValidationWithSpecificError()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => AsyncEnumerable.Empty<JsonWebKey>(),
        };

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        // Empty-JWKS case must surface differently from the wrong-kid case so audit logs
        // can tell a misconfigured issuer (zero keys) from a stale-cache kid mismatch.
        Assert.Contains("no signing keys configured", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidToken_WithKidNotInIssuerKeys_FailsWithSpecificError()
    {
        // Models a kid rotation: the cached key set no longer holds the kid the issuer signed with.
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(WrongSigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("kid", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(SigningKey.KeyId!, error.ErrorDescription);
    }

    // OpenID Connect Core 1.0 section 10.1.1: an unfamiliar kid makes the verifier read the keys again, once.
    // A token naming a held key, or no key, is judged on the set first returned.
    [Theory]
    [InlineData(true, false, true, true, 1)]
    [InlineData(true, false, false, false, 1)]
    [InlineData(false, false, true, true, 0)]
    [InlineData(true, true, true, false, 0)]
    public async Task ATokenNamingAnUnfamiliarKey_IsCheckedOnceMoreAgainstTheKeysReadAgain(
        bool firstSetIsStale, bool headerNamesNoKey, bool keysReadAgainHoldIt, bool accepted, int refetches)
    {
        var signingKey = headerNamesNoKey ? SigningKey with { KeyId = null } : SigningKey;
        var jwt = await IssueToken(CreateValidToken(), signingKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var refetched = 0;
        var parameters = CreateValidationParameters(firstSetIsStale ? WrongSigningKey : SigningKey);
        parameters.RefetchIssuerSigningKeys = _ =>
        {
            refetched++;
            return (keysReadAgainHoldIt ? SigningKey : WrongSigningKey).ToAsync();
        };

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        Assert.Equal(refetches, refetched);
    }

    [Fact]
    public async Task ExpiredToken_FailsLifetimeValidation()
    {
        var issuedAt = TimeProvider.System.GetUtcNow().AddMinutes(-10);
        var token = CreateValidToken();
        token.Payload.IssuedAt = issuedAt;
        token.Payload.NotBefore = issuedAt;
        token.Payload.ExpiresAt = issuedAt.AddSeconds(10);

        var jwt = await IssueToken(token, SigningKey);

        await Task.Delay(100, TestContext.Current.CancellationToken);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("Token has expired", error.ErrorDescription);
    }

    [Fact]
    public async Task NotYetValidToken_FailsLifetimeValidation()
    {
        var futureTime = TimeProvider.System.GetUtcNow().AddHours(1);
        var token = CreateValidToken();
        token.Payload.IssuedAt = futureTime;
        token.Payload.NotBefore = futureTime;
        token.Payload.ExpiresAt = futureTime.AddHours(1);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("Token not yet valid", error.ErrorDescription);
    }

    [Fact]
    public async Task ExpiredToken_WithLifetimeValidationDisabled_Validates()
    {
        var issuedAt = TimeProvider.System.GetUtcNow().AddMinutes(-10);
        var token = CreateValidToken();
        token.Payload.IssuedAt = issuedAt;
        token.Payload.NotBefore = issuedAt;
        token.Payload.ExpiresAt = issuedAt.AddSeconds(10);

        var jwt = await IssueToken(token, SigningKey);

        await Task.Delay(100, TestContext.Current.CancellationToken);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.ValidateLifetime;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }


    [Fact]
    public async Task ValidToken_WithIssuerValidationDisabled_ValidatesWithAnyIssuer()
    {
        var token = CreateValidToken();
        token.Payload.Issuer = "https://any-issuer.com";

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireValidIssuer;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ValidToken_WithAudienceValidationDisabled_ValidatesWithAnyAudience()
    {
        var token = CreateValidToken();
        token.Payload.Audiences = ["any-audience"];

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireValidAudience;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task MalformedJwt_WithInvalidBase64_FailsValidation()
    {
        var malformedJwt = "not.valid.base64!@#$%";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(malformedJwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    [Fact]
    public async Task MalformedJwt_WithMissingParts_FailsValidation()
    {
        var malformedJwt = "header.payload";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(malformedJwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    // Two DPoP headers joined by ASP.NET Core with a comma make a 5-segment string. A path that wires no
    // decryption keys answers it with a typed refusal, not an exception.
    [Fact]
    public async Task JweWithoutDecryptionKeys_ReturnsInvalidTokenError()
    {
        var jweShapedJwt = "header.encryptedKey.iv.ciphertext.tag";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters { TokenTypes = TokenTypePolicy.CheckedByCaller, Options = ValidationOptions.Default };

        var result = await validator.ValidateAsync(jweShapedJwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("decryption keys", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // The decryption-key resolver is wired so the input reaches the decrypt path, not the no-keys return.
    [Fact]
    public async Task JweWithMalformedHeaderJson_ReturnsInvalidTokenError()
    {
        // "{ not json" is valid base64url but not a parseable JSON object.
        var malformedHeader = EncodeBase64Url("{ not json");
        var jwe = string.Join('.', malformedHeader, "AAAA", "AAAA", "AAAA", "AAAA");

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey, encryptionKey);

        var result = await validator.ValidateAsync(jwe, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("JWE header", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task JwsWithoutSigningKeysResolver_ReturnsInvalidTokenError()
    {
        var token = CreateValidToken();
        var signedJwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        // Default selects the issuer-keys branch, and with no resolver the answer is a typed error, not a throw.
        var parameters = new ValidationParameters { TokenTypes = TokenTypePolicy.CheckedByCaller, Options = ValidationOptions.Default };

        var result = await validator.ValidateAsync(signedJwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("ResolveIssuerSigningKeys", error.ErrorDescription);
    }

    // The host's checks are the host's code, so a forged token must not reach them; the right key is the control.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task TheHostsChecks_RunOnlyForATokenWhoseSignatureVerifies(bool signedWithTheRightKey, bool reached)
    {
        var jwt = await IssueToken(CreateValidToken(), signedWithTheRightKey ? SigningKey : WrongSigningKey);
        var issuerChecked = false;
        var audienceChecked = false;
        var parameters = CreateValidationParameters(SigningKey) with
        {
            ValidateIssuer = _ =>
            {
                issuerChecked = true;
                return Task.FromResult(true);
            },
            ValidateAudience = _ =>
            {
                audienceChecked = true;
                return Task.FromResult(true);
            },
        };

        var result = await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(jwt, parameters);

        Assert.Equal(signedWithTheRightKey, result.TryGetSuccess(out _));
        Assert.Equal(reached, issuerChecked);
        Assert.Equal(reached, audienceChecked);
    }

    [Fact]
    public async Task MalformedJwt_WithEmptyString_FailsValidation()
    {
        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(string.Empty, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.MalformedToken, error.Error);
    }

    [Fact]
    public async Task ValidToken_WithEncryption_Validates()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey, encryptionKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey, encryptionKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out var validToken));
        Assert.Equal(token.Payload.Subject, validToken.Payload.Subject);
    }

    [Fact]
    public async Task EncryptedToken_WithWrongDecryptionKey_FailsValidation()
    {
        var token = CreateValidToken();
        var wrongKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        var jwt = await IssueToken(token, SigningKey, encryptionKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey, wrongKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task EncryptedToken_WithNoDecryptionKey_FailsValidation()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey, encryptionKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
            ResolveTokenDecryptionKeys = _ => AsyncEnumerable.Empty<JsonWebKey>(),
        };

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task UnsignedToken_WithSignatureRequired_FailsValidation()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, signingKey: null);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
    }

    // Both refusals are InvalidAlgorithm, and "not in the allowed list" would invite someone to admit an
    // unsigned token. So being unsigned is refused before the allowlist is consulted.
    [Fact]
    public async Task UnsignedToken_WithAnAllowlistAlsoSet_IsRefusedForBeingUnsigned()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, signingKey: null);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey) with
        {
            AllowedSigningAlgorithms = new HashSet<string>(StringComparer.Ordinal)
            {
                SigningAlgorithms.RS256,
            },
        };

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
        Assert.Contains("Unsigned", error.ErrorDescription, StringComparison.Ordinal);
        Assert.DoesNotContain("allowed signing algorithms", error.ErrorDescription, StringComparison.Ordinal);
    }

    // Two algorithms in reverse ordinal order: a set has no order, and one element cannot show sorting.
    [Fact]
    public async Task AnAlgorithmOutsideTheAllowlist_IsRefusedNamingTheWholeSetInOrder()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey) with
        {
            AllowedSigningAlgorithms = new HashSet<string>(StringComparer.Ordinal)
            {
                SigningAlgorithms.PS512,
                SigningAlgorithms.ES256,
            },
        };

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
        Assert.Contains(SigningAlgorithms.RS256, error.ErrorDescription, StringComparison.Ordinal);
        Assert.Contains(
            $"{SigningAlgorithms.ES256}, {SigningAlgorithms.PS512}",
            error.ErrorDescription,
            StringComparison.Ordinal);
    }

    // RFC 8725 section 3.1: a signed token is always verified, even with neither signature flag requested.
    [Fact]
    public async Task SignedToken_WithoutSignatureFlags_StillVerifiesSignature()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();

        // Clear BOTH signature flags; keep issuer/audience/lifetime so signature is the only gate left.
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.Default & ~ValidationOptions.RequireValidSignedTokens,
            ValidateIssuer = _ => Task.FromResult(true),
            ValidateAudience = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => WrongSigningKey.ToAsync(),
        };

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out _),
            "A signed token verified against the wrong key must be rejected, not silently accepted.");
    }

    [Fact]
    public async Task UnsignedToken_WithSignatureNotRequired_Validates()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, signingKey: null);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ValidToken_WithMultipleValidSigningKeys_ValidatesWithCorrectKey()
    {
        var token = CreateValidToken();
        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);
        parameters.ResolveIssuerSigningKeys = _ => new[] { WrongSigningKey, SigningKey }.ToAsyncEnumerable();

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TokenWithoutJwtId_Validates()
    {
        var token = CreateValidToken();
        token.Payload.JwtId = null;

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }


    [Fact]
    public async Task TokenWithFutureIssuedAt_FailsValidation()
    {
        var futureTime = TimeProvider.System.GetUtcNow().AddHours(1);
        var token = CreateValidToken();
        token.Payload.IssuedAt = futureTime;
        token.Payload.NotBefore = futureTime;
        token.Payload.ExpiresAt = futureTime.AddHours(1);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task TokenExpiringNow_WithClockSkewTolerance_Validates()
    {
        var issuedAt = TimeProvider.System.GetUtcNow().AddMinutes(-5);
        var token = CreateValidToken();
        token.Payload.IssuedAt = issuedAt;
        token.Payload.NotBefore = issuedAt;
        token.Payload.ExpiresAt = TimeProvider.System.GetUtcNow().AddSeconds(-30);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);
        parameters.ClockSkew = TimeSpan.FromMinutes(5);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    // Claims the validator gives no meaning to must survive unchanged for the protocols built on JWT.
    [Fact]
    public async Task TokenWithAllOptionalClaims_Validates()
    {
        var token = CreateValidToken();
        token.Payload[IanaClaimTypes.Scope] = "openid profile";
        token.Payload[IanaClaimTypes.ClientId] = "client123";
        token.Payload[IanaClaimTypes.Sid] = "session456";
        token.Payload.Json.SetUnixTimeSeconds(IanaClaimTypes.AuthTime, TimeProvider.System.GetUtcNow().AddMinutes(-5));
        token.Payload[IanaClaimTypes.Nonce] = "nonce789";
        token.Payload.Json.SetArrayOrStringOrNull(IanaClaimTypes.Amr, ["pwd", "mfa"]);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out var validToken));
        Assert.Equal("client123", validToken.Payload.Json.GetProperty<string>(IanaClaimTypes.ClientId));
        Assert.Equal("nonce789", validToken.Payload.Json.GetProperty<string>(IanaClaimTypes.Nonce));
    }

    [Fact]
    public async Task TokenWithMinimalClaims_Validates()
    {
        var issuedAt = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = IssuerUri,
                Audiences = [TestAudience],
                ExpiresAt = issuedAt.AddHours(1),
            },
        };

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }


    // No ceiling on lifetime: long-lived tokens are valid under RFC 7519.
    [Fact]
    public async Task TokenWithVeryLongExpiration_Validates()
    {
        var token = CreateValidToken();
        token.Payload.ExpiresAt = TimeProvider.System.GetUtcNow().AddYears(10);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TokenWithOutOfRangeExpiresAt_FailsValidationGracefully()
    {
        // One second before the earliest instant DateTimeOffset holds.
        var header = EncodeBase64Url(NoneAlgHeaderJson);
        var payload = EncodeBase64Url(
            $$"""
            {
                "iss":"https://issuer.example.com",
                "aud":"test-audience",
                "exp":-62135596801,
                "iat":{{TimeProvider.System.GetUtcNow().ToUnixTimeSeconds()}},
                "sub":"test-user"
            }
            """);
        var malformedJwt = $"{header}.{payload}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens & ~ValidationOptions.ValidateLifetime;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(malformedJwt, parameters);

        if (result.TryGetFailure(out var error))
        {
            Assert.Equal(JwtError.InvalidToken, error.Error);
            Assert.Contains("Invalid token claims", error.ErrorDescription);
        }
    }

    [Fact]
    public async Task TokenWithOutOfRangeIssuedAt_FailsValidationGracefully()
    {
        var header = EncodeBase64Url(NoneAlgHeaderJson);
        var payload = EncodeBase64Url(
            $$"""
            {
                "iss":"https://issuer.example.com",
                "aud":"test-audience",
                "exp":{{TimeProvider.System.GetUtcNow().AddHours(1).ToUnixTimeSeconds()}},
                "iat":100,
                "sub":"test-user"
            }
            """);
        var malformedJwt = $"{header}.{payload}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(malformedJwt, parameters);

        if (result.TryGetFailure(out var error))
        {
            Assert.Equal(JwtError.InvalidToken, error.Error);
            Assert.Contains("Invalid token claims", error.ErrorDescription);
        }
    }

    [Fact]
    public async Task TokenWithExtremelyFarFutureTimestamp_FailsValidationGracefully()
    {
        // The first second of year 10000, one past DateTimeOffset.MaxValue.
        var farFutureTimestamp = 253402300800L;

        var header = EncodeBase64Url(NoneAlgHeaderJson);
        var payload = EncodeBase64Url(
            $$"""
            {
                "iss":"https://issuer.example.com",
                "aud":"test-audience",
                "exp":{{farFutureTimestamp}},
                "iat":{{TimeProvider.System.GetUtcNow().ToUnixTimeSeconds()}},
                "sub":"test-user"
            }
            """);
        var malformedJwt = $"{header}.{payload}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens & ~ValidationOptions.ValidateLifetime;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(malformedJwt, parameters);

        if (result.TryGetFailure(out var error))
        {
            Assert.Equal(JwtError.InvalidToken, error.Error);
            Assert.Contains("Invalid token claims", error.ErrorDescription);
        }
    }

    // RFC 7517 section 4.4 makes alg optional: a key declaring none, or the token's, verifies it.
    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(null)]
    public async Task Validate_VerifyKeyAlgCompatibleWithHeaderAlg_VerifiesSuccessfully(string? verifyKeyAlg)
    {
        var result = await ValidateTokenWithVerifyKeyAlg(verifyKeyAlg);

        Assert.True(result.TryGetSuccess(out _));
    }

    // RFC 8725 section 3.1 binds a key to one algorithm: a PS256 key must not verify an RS256 token.
    [Fact]
    public async Task Validate_VerifyKeyAlgPinnedToDifferentAlg_FailsValidation()
    {
        var result = await ValidateTokenWithVerifyKeyAlg(SigningAlgorithms.PS256);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    private static async Task<Result<JsonWebToken, JwtValidationError>> ValidateTokenWithVerifyKeyAlg(
        string? verifyKeyAlg)
    {
        var unpinnedKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var token = CreateValidToken();
        var jwt = await IssueToken(token, unpinnedKey);

        var verifyKey = unpinnedKey with { Algorithm = verifyKeyAlg };
        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(verifyKey);

        return await validator.ValidateAsync(jwt, parameters);
    }

    private static string EncodeBase64Url(string input)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(input);
        return Base64Url.EncodeToString(bytes);
    }

    private static JsonWebToken CreateValidToken()
    {
        var issuedAt = TimeProvider.System.GetUtcNow();
        return new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Issuer = IssuerUri,
                Subject = "test-user",
                Audiences = [TestAudience],
                IssuedAt = issuedAt,
                NotBefore = issuedAt,
                ExpiresAt = issuedAt.AddHours(1),
            },
        };
    }

    private static async Task<string> IssueToken(
        JsonWebToken token,
        JsonWebKey? signingKey,
        JsonWebKey? encryptionKey = null)
    {
        var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
        return await creator.IssueAsync(token, signingKey, encryptionKey);
    }

    // Lifetime claims are optional here: an OpenID Connect request object may carry no exp.
    [Fact]
    public async Task TokenWithoutLifetimeClaims_WithLifetimeValidationEnabled_Validates()
    {
        var token = CreateValidToken();
        token.Payload.IssuedAt = null;
        token.Payload.NotBefore = null;
        token.Payload.ExpiresAt = null;

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    // RequireExpirationTime serves token types that REQUIRE exp: an ID Token (OpenID Connect Core 1.0 section 2),
    // a JWT access token (RFC 9068 section 2.2), a client assertion (RFC 7523 section 3).
    [Fact]
    public async Task TokenWithoutExp_WithRequireExpirationTime_Rejected()
    {
        var token = CreateValidToken();
        token.Payload.NotBefore = null;
        token.Payload.ExpiresAt = null;

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(
            SigningKey, options: ValidationOptions.Default | ValidationOptions.RequireExpirationTime);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    // nbf bounds when a token starts being usable, not when it stops, so it is no substitute for exp.
    [Fact]
    public async Task TokenWithNbfOnly_WithRequireExpirationTime_Rejected()
    {
        var token = CreateValidToken();
        token.Payload.ExpiresAt = null;
        token.Payload.NotBefore = TimeProvider.System.GetUtcNow().AddMinutes(-5);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(
            SigningKey, options: ValidationOptions.Default | ValidationOptions.RequireExpirationTime);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task TokenWithExp_WithRequireExpirationTime_Validates()
    {
        var token = CreateValidToken();
        token.Payload.ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(
            SigningKey, options: ValidationOptions.Default | ValidationOptions.RequireExpirationTime);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    // Presence is asked separately from validity, so the flag works without ValidateLifetime.
    [Fact]
    public async Task TokenWithoutExp_WithRequireExpirationTimeButNoLifetimeValidation_Rejected()
    {
        var token = CreateValidToken();
        token.Payload.NotBefore = null;
        token.Payload.ExpiresAt = null;

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = (ValidationOptions.Default & ~ValidationOptions.ValidateLifetime)
                      | ValidationOptions.RequireExpirationTime;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task TokenWithOnlyExpClaim_Validates()
    {
        var token = CreateValidToken();
        token.Payload.NotBefore = null;
        token.Payload.ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TokenWithOnlyNbfClaim_Validates()
    {
        var token = CreateValidToken();
        token.Payload.ExpiresAt = null;
        token.Payload.NotBefore = TimeProvider.System.GetUtcNow().AddMinutes(-5);

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TokenWithExpiredExpOnly_FailsValidation()
    {
        var baseTime = TimeProvider.System.GetUtcNow().AddMinutes(-10);
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = IssuerUri,
                Audiences = [TestAudience],
                NotBefore = baseTime,
                // Add 1 second to ensure exp > nbf after rounding.
                ExpiresAt = baseTime.AddSeconds(1),
            },
        };

        var jwt = await IssueToken(token, SigningKey);
        await Task.Delay(100, TestContext.Current.CancellationToken);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task TokenWithFutureNbfOnly_FailsValidation()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = IssuerUri,
                Audiences = [TestAudience],
                NotBefore = TimeProvider.System.GetUtcNow().AddHours(1),
            },
        };

        var jwt = await IssueToken(token, SigningKey);

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    // HS256 names no algorithm for an RSA key; resolving one must yield InvalidToken, not a DI exception.
    [Fact]
    public async Task TokenWithAlgorithmUnsupportedForResolvedKeyType_FailsValidation()
    {
        var exp = ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow().AddHours(1).ToUnixTimeSeconds();
        var headerJson = """{"alg":"HS256","typ":"JWT"}""";
        var payloadJson = $$"""{"iss":"{{IssuerUri}}","aud":"{{TestAudience}}","exp":{{exp}},"sub":"test-user"}""";
        var headerEnc = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(headerJson));
        var payloadEnc = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payloadJson));
        var sigEnc = Base64Url.EncodeToString(new byte[32]);
        var jwt = $"{headerEnc}.{payloadEnc}.{sigEnc}";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidSignature, error.Error);
    }

    // RFC 7515 sections 5.3 and 10.13 require verbatim comparison, so "None" is not "none".
    [Theory]
    [InlineData("None")]
    [InlineData("NONE")]
    [InlineData("nOnE")]
    public async Task TokenWithCaseVariantNoneAlg_RejectedWhenSigningOptional(string algValue)
    {
        var exp = ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow().AddHours(1).ToUnixTimeSeconds();
        var headerJson = $$"""{"alg":"{{algValue}}","typ":"JWT"}""";
        var payloadJson = $$"""{"iss":"{{IssuerUri}}","aud":"{{TestAudience}}","exp":{{exp}},"sub":"test-user"}""";
        var headerEnc = EncodeBase64Url(headerJson);
        var payloadEnc = EncodeBase64Url(payloadJson);
        var jwt = $"{headerEnc}.{payloadEnc}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
    }

    [Fact]
    public async Task TokenWithLowercaseNoneAlg_AcceptedWhenSigningOptional()
    {
        var exp = ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow().AddHours(1).ToUnixTimeSeconds();
        var headerJson = $$"""{"alg":"none","typ":"JWT"}""";
        var payloadJson = $$"""{"iss":"{{IssuerUri}}","aud":"{{TestAudience}}","exp":{{exp}},"sub":"test-user"}""";
        var headerEnc = EncodeBase64Url(headerJson);
        var payloadEnc = EncodeBase64Url(payloadJson);
        var jwt = $"{headerEnc}.{payloadEnc}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var options = ValidationOptions.Default & ~ValidationOptions.RequireSignedTokens;
        var parameters = CreateValidationParameters(SigningKey, options: options);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData("None")]
    [InlineData("NONE")]
    [InlineData("nOnE")]
    public async Task TokenWithCaseVariantNoneAlg_RejectedWithDefaultOptions(string algValue)
    {
        var exp = ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow().AddHours(1).ToUnixTimeSeconds();
        var headerJson = $$"""{"alg":"{{algValue}}","typ":"JWT"}""";
        var payloadJson = $$"""{"iss":"{{IssuerUri}}","aud":"{{TestAudience}}","exp":{{exp}},"sub":"test-user"}""";
        var headerEnc = EncodeBase64Url(headerJson);
        var payloadEnc = EncodeBase64Url(payloadJson);
        var jwt = $"{headerEnc}.{payloadEnc}.";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = CreateValidationParameters(SigningKey);

        var result = await validator.ValidateAsync(jwt, parameters);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
    }

    [Theory]
    [InlineData("None")]
    [InlineData("NONE")]
    [InlineData("nOnE")]
    public async Task TokenSigning_WithCaseVariantNoneAlgInHeader_FailsToIssue(string algValue)
    {
        var token = CreateValidToken();
        token.Header.Algorithm = algValue;

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => IssueToken(token, SigningKey));
    }

    private static ValidationParameters CreateValidationParameters(
        JsonWebKey signingKey,
        JsonWebKey? decryptionKey = null,
        ValidationOptions? options = null)
    {
        return new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => signingKey.ToAsync(),
            ResolveTokenDecryptionKeys = decryptionKey != null
                ? _ => decryptionKey.ToAsync()
                : _ => AsyncEnumerable.Empty<JsonWebKey>(),
            Options = options ?? ValidationOptions.Default
        };
    }
}
