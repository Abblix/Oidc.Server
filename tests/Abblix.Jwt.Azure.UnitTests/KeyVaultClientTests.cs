// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Azure;
using Azure.Identity;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Abblix.Tests.Shared;
using Xunit;
using Abblix.Jwt.ExternalKeys;

namespace Abblix.Jwt.Azure.UnitTests;

public sealed class KeyVaultClientTests : IDisposable
{
    private static readonly Uri VaultUri = new("https://contoso.vault.azure.net/");

    // In production IHttpClientFactory owns the HttpClient and the custodian never disposes it, so the test
    // owns that lifetime.
    private readonly List<HttpClient> _httpClients = [];

    private KeyVaultClient ClientOver(
        StubHttpMessageHandler handler,
        TimeProvider? timeProvider = null,
        ILogger<KeyVaultClient>? logger = null)
    {
        var httpClient = new HttpClient(handler);
        _httpClients.Add(httpClient);
        return new KeyVaultClient(
            logger ?? NullLogger<KeyVaultClient>.Instance,
            new AzureKeyVaultOptions { KeyVaultUri = VaultUri },
            new StaticTokenCredential(),
            httpClient,
            timeProvider ?? TimeProvider.System);
    }

    // Key Vault decrypts under the RSA algorithms only and has no key agreement primitive.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.EcdhEs, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes256KW, false)]
    public void KeyVaultServes_TheRsaAlgorithms(string algorithm, bool served)
        => Assert.Equal(served, ClientOver(new StubHttpMessageHandler(_ => throw new InvalidOperationException()))
            .ServesKeyManagement(algorithm));

    [Fact]
    public async Task TheClientOfAKeyVersion_IsKeptWhileUsed_AndLetGoWhenIdle()
    {
        var ct = TestContext.Current.CancellationToken;
        using var key = KeyFor(SigningAlgorithms.RS256);
        var handler = SignResponder("oidc-sign", [1, 2, 3], key.Bundle);
        var time = new FakeTimeProvider();
        var custodian = ClientOver(handler, time);

        var halfIdle = CryptographyClients.IdleLifetime / 2;
        await custodian.SignAsync("oidc-sign/v1", SigningAlgorithms.RS256, [9], ct);
        foreach (var _ in Enumerable.Range(0, 4))
        {
            time.Advance(halfIdle);
            await custodian.SignAsync("oidc-sign/v1", SigningAlgorithms.RS256, [9], ct);
        }

        Assert.Equal(1, KeyReads(handler));

        time.Advance(CryptographyClients.IdleLifetime + TimeSpan.FromSeconds(1));
        await custodian.SignAsync("oidc-sign/v1", SigningAlgorithms.RS256, [9], ct);
        Assert.Equal(2, KeyReads(handler));
    }

    // The requests that read the key itself, as a new crypto client does before its first operation
    private static int KeyReads(StubHttpMessageHandler handler)
        => handler.Requests.Count(request => request.Method == HttpMethod.Get);


    [Fact]
    public async Task AVaultThatCannotBeReachedIsTemporary()
    {
        // A connection that could not be made says nothing about the request, and the next one may succeed.
        // Reported as permanent it tells a caller never to come back from an outage that clears itself.
        var handler = new StubHttpMessageHandler(_ => throw new HttpRequestException("no route to host"));

        await Assert.ThrowsAsync<KeyCustodianUnavailableException>(() => ClientOver(handler).SignAsync(
            "oidc-sign/1", SigningAlgorithms.RS256, [1], TestContext.Current.CancellationToken));
    }


    [Theory]
    // Never answered at all, which the SDK reports as no status
    [InlineData(0, true)]
    // The service gave up waiting for a request, not one it disliked.
    [InlineData(408, true)]
    // Throttled per vault
    [InlineData(429, true)]
    [InlineData(500, true)]
    [InlineData(503, true)]
    // The request was wrong, and will be next time.
    [InlineData(400, false)]
    [InlineData(401, false)]
    [InlineData(403, false)]
    [InlineData(404, false)]
    public void TheStatusesReadAsTemporaryAreTheOnesWaitingCanCure(int status, bool temporary)
        => Assert.Equal(temporary, AzureFailure.IsTransient(status));

    public void Dispose()
    {
        foreach (var httpClient in _httpClients)
            httpClient.Dispose();
    }

    private static async Task<JsonWebKey> FirstPublicKeyAsync(IAsyncEnumerable<KeyVersion> versions)
    {
        await using var enumerator = versions.GetAsyncEnumerator();
        if (!await enumerator.MoveNextAsync())
            throw new InvalidOperationException("The custodian returned no key versions.");
        return enumerator.Current.PublicKey;
    }

    [Fact]
    public async Task GetKeyVersionsAsync_ImportsAnRsaKeyThroughTheInjectedTransport()
    {
        using var rsa = RSA.Create(2048);
        var expected = rsa.ExportParameters(false);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/versions", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyVersionsList(VaultUri, "oidc-sign", ("v1", 1_700_000_000L)))
                : StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-sign", expected)));

        var key = await FirstPublicKeyAsync(ClientOver(handler).GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken));

        var rsaKey = Assert.IsType<RsaJsonWebKey>(key);
        Assert.Equal(expected.Modulus, rsaKey.Modulus);
        Assert.False(rsaKey.HasPrivateKey);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_ImportsAnEcKeyThroughTheInjectedTransport()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/versions", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyVersionsList(VaultUri, "oidc-sign", ("v1", 1_700_000_000L)))
                : StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.EcKeyBundle(VaultUri, "oidc-sign", ecdsa.ExportParameters(false))));

        var key = await FirstPublicKeyAsync(ClientOver(handler).GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken));

        var ecKey = Assert.IsType<EllipticCurveJsonWebKey>(key);
        Assert.Equal("P-256", ecKey.Curve);
        Assert.False(ecKey.HasPrivateKey);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_PublishesEveryEnabledVersion_WithVersionedKidsAndCreationTimes()
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        var created1 = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000L);
        var created2 = DateTimeOffset.FromUnixTimeSeconds(1_710_000_000L);

        var handler = new StubHttpMessageHandler(request =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/versions", StringComparison.Ordinal))
                return StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyVersionsList(
                    VaultUri, "oidc-sign", ("v1", created1.ToUnixTimeSeconds()), ("v2", created2.ToUnixTimeSeconds())));

            // The bundle's own kid is ignored - the client stamps the kid from the key name and version.
            var parameters = path.EndsWith("/v1", StringComparison.Ordinal)
                ? rsa1.ExportParameters(false)
                : rsa2.ExportParameters(false);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-sign", parameters));
        });

        var versions = new List<KeyVersion>();
        await foreach (var version in ClientOver(handler).GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken))
            versions.Add(version);

        Assert.Equal(2, versions.Count);
        var first = versions.Single(version => version.PublicKey.KeyId == "oidc-sign/v1");
        var second = versions.Single(version => version.PublicKey.KeyId == "oidc-sign/v2");
        Assert.Equal(created1, first.CreatedAt);
        Assert.Equal(created2, second.CreatedAt);
        Assert.Equal(rsa1.ExportParameters(false).Modulus, Assert.IsType<RsaJsonWebKey>(first.PublicKey).Modulus);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_SkipsADisabledVersion()
    {
        // Disabling a version is how an operator revokes a compromised key; publishing it would leave it in
        // the JWKS and eligible to sign.
        using var rsa = RSA.Create(2048);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/versions", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyVersionsList(
                    VaultUri,
                    "oidc-sign",
                    ("live", 1_700_000_000L, true),
                    ("revoked", 1_710_000_000L, false)))
                : StubHttpMessageHandler.Json(
                    HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-sign", rsa.ExportParameters(false))));

        var versions = new List<KeyVersion>();
        await foreach (var version in ClientOver(handler).GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken))
            versions.Add(version);

        Assert.Equal("oidc-sign/live", Assert.Single(versions).PublicKey.KeyId);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_FailsWhenAVersionHasNoCreationTime()
    {
        // The creation time decides which version signs. One of unknown age stops the enumeration: dated to
        // year one, it would silently be ineligible to produce with.
        using var rsa = RSA.Create(2048);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/versions", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyVersionsList(
                    VaultUri, "oidc-sign", ("undated", null, true)))
                : StubHttpMessageHandler.Json(
                    HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-sign", rsa.ExportParameters(false))));

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await foreach (var _ in ClientOver(handler).GetKeyVersionsAsync(
                               "oidc-sign", TestContext.Current.CancellationToken))
            {
                // Enumerating is the act under test; the failure arrives before any version is produced.
            }
        });

        Assert.Contains("oidc-sign/undated", exception.Message);
    }

    [Fact]
    public async Task UnwrapKeyAsync_RejectsUnsupportedAlgorithm_WithoutCallingTheVault()
    {
        // Mapping an unsupported algorithm onto one the vault accepts would decrypt under one never asked for.
        // The refusal is a null, as for any token that does not open: the algorithm is the sender's choice.
        var handler = new StubHttpMessageHandler(_ =>
            throw new InvalidOperationException("the vault must not be called for an unsupported algorithm"));
        var logger = new RecordingLogger<KeyVaultClient>();

        var key = await ClientOver(handler, logger: logger).UnwrapKeyAsync(
            "oidc-enc/v1",
            EncryptionAlgorithms.KeyManagement.EcdhEs,
            new JsonWebTokenHeader(new JsonObject()),
            [5, 5],
            TestContext.Current.CancellationToken);

        Assert.Null(key);
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogEvents.KeyVaultClient.AlgorithmNotServed, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    [Fact]
    public async Task SignAsync_Rs256_SignsThroughTheInjectedTransport()
    {
        var signature = new byte[] { 3, 1, 4, 1, 5, 9 };
        using var rsa = RSA.Create(2048);
        var handler = SignResponder("oidc-sign", signature, AzureResponses.KeyBundle(VaultUri, "oidc-sign", rsa.ExportParameters(false)));

        var result = await ClientOver(handler).SignAsync(
            "oidc-sign/v1", SigningAlgorithms.RS256, [9, 9], TestContext.Current.CancellationToken);

        Assert.Equal(signature, result);
    }

    [Fact]
    public async Task SignAsync_Es256_SignsThroughTheInjectedTransport()
    {
        var signature = new byte[] { 2, 7, 1, 8, 2, 8 };
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = SignResponder("oidc-sign", signature, AzureResponses.EcKeyBundle(VaultUri, "oidc-sign", ecdsa.ExportParameters(false)));

        var result = await ClientOver(handler).SignAsync(
            "oidc-sign/v1", SigningAlgorithms.ES256, [9, 9], TestContext.Current.CancellationToken);

        Assert.Equal(signature, result);
    }

    [Fact]
    public async Task SignAsync_RejectsUnsupportedAlgorithm()
    {
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));

        await Assert.ThrowsAsync<NotSupportedException>(() => ClientOver(handler)
            .SignAsync("oidc-sign/v1", "HS256", [1], TestContext.Current.CancellationToken));

        Assert.Null(handler.LastRequest);
    }

    [Fact]
    public async Task DecryptAsync_RsaOaep256_UnwrapsThroughTheInjectedTransport()
    {
        var plaintext = new byte[] { 2, 7, 1, 8 };
        using var rsa = RSA.Create(2048);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/decrypt", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.CryptoResult(VaultUri, "oidc-enc", plaintext))
                : StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-enc", rsa.ExportParameters(false))));

        var result = await ClientOver(handler).UnwrapKeyAsync(
            "oidc-enc/v1", EncryptionAlgorithms.KeyManagement.RsaOaep256, new JsonWebTokenHeader(new JsonObject()),
            [5, 5], TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, result);
    }

    // The mapping picks the RSA padding: a wrong one returns bytes that are not the content encryption key,
    // and fails later as a decryption error.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5)]
    public async Task UnwrapKeyAsync_AcceptsEveryKeyManagementAlgorithmItMaps(string algorithm)
    {
        var plaintext = new byte[] { 4, 2 };
        using var rsa = RSA.Create(2048);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/decrypt", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.CryptoResult(VaultUri, "oidc-enc", plaintext))
                : StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-enc", rsa.ExportParameters(false))));

        var result = await ClientOver(handler).UnwrapKeyAsync(
            "oidc-enc/v1", algorithm, new JsonWebTokenHeader(new JsonObject()),
            [5, 5], TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, result);
    }

    // Key Vault has no key-agreement primitive, and a fallback would derive a secret the peer did not.
    // The refusal is a null, as for any token that does not open.
    [Fact]
    public async Task AgreeKeyAsync_IsRefused_BecauseKeyVaultHasNoAgreementPrimitive()
    {
        using var rsa = RSA.Create(2048);
        var handler = new StubHttpMessageHandler(_ =>
            StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-enc", rsa.ExportParameters(false))));

        var logger = new RecordingLogger<KeyVaultClient>();

        var secret = await ClientOver(handler, logger: logger).AgreeKeyAsync(
            "oidc-enc/v1", EncryptionAlgorithms.KeyManagement.EcdhEs, new EllipticCurveJsonWebKey(),
            TestContext.Current.CancellationToken);

        Assert.Null(secret);

        // The refusal reaches the token's sender as nothing at all; the operator who published the key needs a
        // record naming the algorithm, or the failure reads as tokens encrypted to another key.
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogEvents.KeyVaultClient.AlgorithmNotServed, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    [Fact]
    public async Task DecryptAsync_ReturnsNull_OnBadRequest()
    {
        // A rejected ciphertext is the ONE case that becomes null: the seam needs a wrong key to be
        // indistinguishable from bad padding, which is what closes the padding oracle.
        var result = await DecryptWithVaultAnswering(
            HttpStatusCode.BadRequest, """{"error":{"code":"BadParameter","message":"invalid ciphertext"}}""");

        Assert.Null(result);
    }

    [Fact]
    public async Task DecryptAsync_Throws_OnForbidden()
    {
        // The identity lost its Crypto User role. That is our fault, not the client's, and reporting it as a
        // failed decryption would tell every caller its JWE is bad while the vault is simply refusing us.
        await Assert.ThrowsAsync<KeyCustodianFailedException>(() => DecryptWithVaultAnswering(
            HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"denied"}}"""));
    }

    [Fact]
    public async Task DecryptAsync_Throws_OnThrottling()
    {
        // This key is on the token path, so 429 is routine. Read as null, it would silently reject every
        // encrypted token for as long as the throttle lasts, and blame the clients.
        await Assert.ThrowsAsync<KeyCustodianUnavailableException>(() => DecryptWithVaultAnswering(
            HttpStatusCode.TooManyRequests, """{"error":{"code":"Throttled","message":"slow down"}}"""));
    }

    private async Task<byte[]?> DecryptWithVaultAnswering(HttpStatusCode status, string body)
    {
        using var rsa = RSA.Create(2048);
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/decrypt", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(status, body)
                : StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.KeyBundle(VaultUri, "oidc-enc", rsa.ExportParameters(false))));

        return await ClientOver(handler).UnwrapKeyAsync(
            "oidc-enc/v1", EncryptionAlgorithms.KeyManagement.RsaOaep256, new JsonWebTokenHeader(new JsonObject()),
            [5, 5], TestContext.Current.CancellationToken);
    }

    // The crypto client may fetch the key (a JIT GET) before the remote sign; return the key bundle for the GET and
    // the signature for the POST to /sign.
    private static StubHttpMessageHandler SignResponder(string keyName, byte[] signature, string keyBundle)
        => new(request => request.RequestUri!.AbsolutePath.EndsWith("/sign", StringComparison.Ordinal)
            ? StubHttpMessageHandler.Json(HttpStatusCode.OK, AzureResponses.CryptoResult(VaultUri, keyName, signature))
            : StubHttpMessageHandler.Json(HttpStatusCode.OK, keyBundle));

    // The wire algorithm name is not asserted: the SDK writes the body through its own pipeline, so this
    // transport seam sees no content, and an arm naming the wrong algorithm still passes here.
    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.RS384)]
    [InlineData(SigningAlgorithms.RS512)]
    [InlineData(SigningAlgorithms.PS256)]
    [InlineData(SigningAlgorithms.PS384)]
    [InlineData(SigningAlgorithms.PS512)]
    [InlineData(SigningAlgorithms.ES256)]
    [InlineData(SigningAlgorithms.ES384)]
    [InlineData(SigningAlgorithms.ES512)]
    public async Task SignAsync_AcceptsEveryAlgorithmItAdvertises(string jwsAlgorithm)
    {
        var signature = new byte[] { 1, 2, 3 };
        using var key = KeyFor(jwsAlgorithm);
        var handler = SignResponder("oidc-sign", signature, key.Bundle);

        var result = await ClientOver(handler).SignAsync(
            "oidc-sign/v1", jwsAlgorithm, [9, 9], TestContext.Current.CancellationToken);

        Assert.Equal(signature, result);
        Assert.Contains(
            handler.Requests,
            request => request.RequestUri!.AbsolutePath.EndsWith("/sign", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5)]
    public async Task UnwrapKeyAsync_AcceptsEveryAlgorithmItAdvertises(string jweAlgorithm)
    {
        var unwrapped = new byte[] { 7, 7, 7 };
        using var rsa = RSA.Create(2048);
        var bundle = AzureResponses.KeyBundle(VaultUri, "oidc-enc", rsa.ExportParameters(false));

        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/decrypt", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(
                    HttpStatusCode.OK, AzureResponses.CryptoResult(VaultUri, "oidc-enc", unwrapped))
                : StubHttpMessageHandler.Json(HttpStatusCode.OK, bundle));

        var result = await ClientOver(handler).UnwrapKeyAsync(
            "oidc-enc/v1", jweAlgorithm, new JsonWebTokenHeader(new JsonObject()), [5, 5],
            TestContext.Current.CancellationToken);

        Assert.Equal(unwrapped, result);
        Assert.Contains(
            handler.Requests,
            request => request.RequestUri!.AbsolutePath.EndsWith("/decrypt", StringComparison.Ordinal));
    }

    // The published kid is name/version; one that cannot be split was not minted here, and guessing a name
    // from it would ask the vault to sign with whatever key matched.
    [Theory]
    [InlineData("no-version-at-all")]
    [InlineData("/leading-slash")]
    [InlineData("trailing-slash/")]
    public async Task SignAsync_RefusesAKeyIdThatNamesNoVersion(string keyId)
    {
        var handler = new StubHttpMessageHandler(_ =>
            throw new InvalidOperationException("the vault must not be called for a malformed key id"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => ClientOver(handler).SignAsync(
            keyId, SigningAlgorithms.RS256, [9, 9], TestContext.Current.CancellationToken));
    }

    // A half-configured principal falls back to the ambient identity, which may succeed as the wrong one.
    // Unset parts are empty strings, not nulls: the options default to "".
    [Theory]
    [InlineData("tenant", "client", "secret", true)]
    [InlineData("", "client", "secret", false)]
    [InlineData("tenant", "", "secret", false)]
    [InlineData("tenant", "client", "", false)]
    [InlineData("   ", "client", "secret", false)]
    public void BuildCredential_UsesTheServicePrincipalOnlyWhenItIsComplete(
        string tenantId, string clientId, string clientSecret, bool expectServicePrincipal)
    {
        var credential = KeyVaultClient.BuildCredential(new AzureKeyVaultOptions
        {
            KeyVaultUri = VaultUri,
            TenantId = tenantId,
            ClientId = clientId,
            ClientSecret = clientSecret,
        });

        Assert.Equal(expectServicePrincipal, credential is ClientSecretCredential);
    }

    private static SigningKey KeyFor(string algorithm) => algorithm switch
    {
        SigningAlgorithms.ES256 => SigningKey.Ec(ECCurve.NamedCurves.nistP256, "P-256"),
        SigningAlgorithms.ES384 => SigningKey.Ec(ECCurve.NamedCurves.nistP384, "P-384"),
        SigningAlgorithms.ES512 => SigningKey.Ec(ECCurve.NamedCurves.nistP521, "P-521"),
        _ => SigningKey.Rsa(),
    };

    private sealed class SigningKey(IDisposable key, string bundle) : IDisposable
    {
        public string Bundle { get; } = bundle;

        public static SigningKey Rsa()
        {
            var rsa = RSA.Create(2048);
            return new SigningKey(rsa, AzureResponses.KeyBundle(VaultUri, "oidc-sign", rsa.ExportParameters(false)));
        }

        public static SigningKey Ec(ECCurve curve, string curveName)
        {
            var ecdsa = ECDsa.Create(curve);
            return new SigningKey(
                ecdsa, AzureResponses.EcKeyBundle(VaultUri, "oidc-sign", ecdsa.ExportParameters(false), curveName));
        }

        public void Dispose() => key.Dispose();
    }
}
