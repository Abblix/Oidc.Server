// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Abblix.Tests.Shared;
using Xunit;
using Abblix.Jwt.ExternalKeys;

namespace Abblix.Jwt.Vault.UnitTests;

public sealed class VaultTransitClientTests : IDisposable
{
    // In production IHttpClientFactory owns the HttpClient and the custodian never disposes it, so the test
    // tracks every created one and disposes it itself.
    private readonly List<HttpClient> _httpClients = [];

    private TransitCustodian ClientOver(StubHttpMessageHandler handler)
        => ClientOver(handler, NullLogger<TransitCustodian>.Instance);

    private TransitCustodian ClientOver(StubHttpMessageHandler handler, ILogger<TransitCustodian> logger)
    {
        // The address stops at the server root, as the shared transport's does: the mount is the custodian's to
        // spell into every path, because the key ring rides this same client on a different one.
        var httpClient = new HttpClient(handler) { BaseAddress = new Uri("https://vault.test/v1/") };
        _httpClients.Add(httpClient);

        return new TransitCustodian(
            logger,
            new StubHttpClientFactory(httpClient),
            Options.Create(new VaultTransitOptions { TransitMount = "transit" }));
    }


    // Transit decrypts under RSA-OAEP-256 alone and has no key agreement.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.EcdhEs, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes256KW, false)]
    public void TransitServes_RsaOaep256Alone(string algorithm, bool served)
        => Assert.Equal(
            served,
            ClientOver(new StubHttpMessageHandler((_, _) => throw new InvalidOperationException()), NullLogger<TransitCustodian>.Instance)
                .ServesKeyManagement(algorithm));

    [Fact]
    public async Task AFailureIsLoggedWhereTheVaultsAnswerIsStillVisible()
    {
        // The endpoint answering 503 knows only that something threw; this line names the path and says
        // whether waiting helps.
        var logger = new RecordingLogger<TransitCustodian>();
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.ServiceUnavailable, new { errors = new[] { "Vault is sealed" } }));

        await Assert.ThrowsAsync<KeyCustodianUnavailableException>(() => ClientOver(handler, logger).SignAsync(
            "oidc-sign:1", SigningAlgorithms.RS256, [1], TestContext.Current.CancellationToken));

        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.Contains("transit/sign/oidc-sign", entry.Message);
        Assert.Contains("Temporary: True", entry.Message);
    }

    [Fact]
    public async Task AFailureThatWillNotClearSaysSoInTheSameLine()
    {
        var logger = new RecordingLogger<TransitCustodian>();
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.Forbidden, new { errors = new[] { "permission denied" } }));

        await Assert.ThrowsAsync<KeyCustodianFailedException>(() => ClientOver(handler, logger).SignAsync(
            "oidc-sign:1", SigningAlgorithms.RS256, [1], TestContext.Current.CancellationToken));

        Assert.Contains("Temporary: False", Assert.Single(logger.Entries).Message);
    }

    public void Dispose()
    {
        foreach (var httpClient in _httpClients)
            httpClient.Dispose();
    }

    [Fact]
    public async Task SignAsync_Rs256_PostsPkcs1v15Sha256_AndStripsVersionPrefix()
    {
        var signature = new byte[] { 1, 2, 3, 4 };
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK, new { data = new { signature = $"vault:v3:{Convert.ToBase64String(signature)}" } }));
        var client = ClientOver(handler);

        var data = "\t\t"u8.ToArray();
        var result = await client.SignAsync("oidc-sign:2", SigningAlgorithms.RS256, data, TestContext.Current.CancellationToken);

        Assert.Equal(signature, result);

        // The mount is spelled into the path, not baked into the address: the transport is shared with the key
        // ring, which lives on a different mount of the same server.
        Assert.Equal("https://vault.test/v1/transit/sign/oidc-sign", handler.LastRequest!.RequestUri!.ToString());

        using var body = JsonDocument.Parse(handler.LastRequestBody!);
        var root = body.RootElement;
        Assert.Equal(Convert.ToBase64String(data), root.GetProperty("input").GetString());
        Assert.Equal("pkcs1v15", root.GetProperty("signature_algorithm").GetString());
        Assert.Equal("sha2-256", root.GetProperty("hash_algorithm").GetString());
        Assert.False(root.GetProperty("prehashed").GetBoolean());
        // The version the kid pins
        Assert.Equal(2, root.GetProperty("key_version").GetInt32());
    }

    [Fact]
    public async Task SignAsync_Es256_UsesJwsMarshalingSoNoAsn1Conversion()
    {
        // Transit encodes a jws-marshaled signature as unpadded base64url, and these octets spell differently in
        // the two alphabets.
        var signature = new byte[] { 0xFB, 0xFF, 0xBF, 0xFE };
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK, new { data = new { signature = $"vault:v1:{Base64Url.EncodeToString(signature)}" } }));
        var client = ClientOver(handler);

        var result = await client.SignAsync("oidc-sign:4", SigningAlgorithms.ES256, [1], TestContext.Current.CancellationToken);

        Assert.Equal(signature, result);
        using var body = JsonDocument.Parse(handler.LastRequestBody!);
        var root = body.RootElement;
        Assert.Equal("jws", root.GetProperty("marshaling_algorithm").GetString());
        Assert.Equal("sha2-256", root.GetProperty("hash_algorithm").GetString());
        Assert.Equal(4, root.GetProperty("key_version").GetInt32());
        // EC has no signature_algorithm.
        Assert.False(root.TryGetProperty("signature_algorithm", out _));
    }

    [Theory]
    [InlineData(SigningAlgorithms.RS256, "pkcs1v15", "sha2-256")]
    [InlineData(SigningAlgorithms.RS384, "pkcs1v15", "sha2-384")]
    [InlineData(SigningAlgorithms.RS512, "pkcs1v15", "sha2-512")]
    [InlineData(SigningAlgorithms.PS256, "pss", "sha2-256")]
    [InlineData(SigningAlgorithms.PS384, "pss", "sha2-384")]
    [InlineData(SigningAlgorithms.PS512, "pss", "sha2-512")]
    public async Task SignAsync_SendsTheTransitNameOfEveryRsaAlgorithmItAccepts(
        string algorithm, string expectedSignatureAlgorithm, string expectedHashAlgorithm)
    {
        // A transposed mapping arm is not a crash: Vault signs with whatever it is told, the JWS header
        // advertises another algorithm, and only a verifier notices.
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK, new { data = new { signature = "vault:v1:AQID" } }));

        await ClientOver(handler).SignAsync("oidc-sign:1", algorithm, [1], TestContext.Current.CancellationToken);

        using var body = JsonDocument.Parse(handler.LastRequestBody!);
        var root = body.RootElement;
        Assert.Equal(expectedSignatureAlgorithm, root.GetProperty("signature_algorithm").GetString());
        Assert.Equal(expectedHashAlgorithm, root.GetProperty("hash_algorithm").GetString());
    }

    [Theory]
    [InlineData(SigningAlgorithms.ES256, "sha2-256")]
    [InlineData(SigningAlgorithms.ES384, "sha2-384")]
    [InlineData(SigningAlgorithms.ES512, "sha2-512")]
    public async Task SignAsync_SendsTheTransitHashOfEveryEcAlgorithmItAccepts(
        string algorithm, string expectedHashAlgorithm)
    {
        // On the EC side the algorithm is carried by the hash alone.
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK, new { data = new { signature = "vault:v1:AQID" } }));

        await ClientOver(handler).SignAsync("oidc-sign:1", algorithm, [1], TestContext.Current.CancellationToken);

        using var body = JsonDocument.Parse(handler.LastRequestBody!);
        var root = body.RootElement;
        Assert.Equal(expectedHashAlgorithm, root.GetProperty("hash_algorithm").GetString());
        Assert.Equal("jws", root.GetProperty("marshaling_algorithm").GetString());
    }

    [Fact]
    public async Task SignAsync_RejectsUnsupportedAlgorithm_WithoutCallingTransit()
    {
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(HttpStatusCode.OK, new { }));
        var client = ClientOver(handler);

        await Assert.ThrowsAsync<NotSupportedException>(
            () => client.SignAsync("oidc-sign:1", "HS256", [1], TestContext.Current.CancellationToken));

        Assert.Null(handler.LastRequest);
    }

    [Fact]
    public async Task DecryptAsync_FramesCiphertextAsVaultEnvelope_AndReturnsDecodedPlaintext()
    {
        var plaintext = new byte[] { 7, 7, 7 };
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK, new { data = new { plaintext = Convert.ToBase64String(plaintext) } }));
        var client = ClientOver(handler);

        var ciphertext = new byte[] { 5, 5 };
        var result = await client.UnwrapKeyAsync(
            "oidc-enc:3", EncryptionAlgorithms.KeyManagement.RsaOaep256, new JsonWebTokenHeader(new JsonObject()),
            ciphertext, TestContext.Current.CancellationToken);

        Assert.Equal(plaintext, result);
        using var body = JsonDocument.Parse(handler.LastRequestBody!);
        // The kid's version frames the ciphertext.
        Assert.Equal("vault:v3:" + Convert.ToBase64String(ciphertext),
            body.RootElement.GetProperty("ciphertext").GetString());
    }

    [Fact]
    public async Task DecryptAsync_ReturnsNull_OnBadRequest()
    {
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.BadRequest, new { errors = new[] { "decryption failed" } }));
        var client = ClientOver(handler);

        var result = await client.UnwrapKeyAsync(
            "oidc-enc:1", EncryptionAlgorithms.KeyManagement.RsaOaep256, new JsonWebTokenHeader(new JsonObject()),
            [1], TestContext.Current.CancellationToken);

        Assert.Null(result);
    }

    [Fact]
    public async Task DecryptAsync_Throws_OnForbidden()
    {
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.Forbidden, new { errors = new[] { "permission denied" } }));
        var client = ClientOver(handler);

        await Assert.ThrowsAsync<KeyCustodianFailedException>(() => client.UnwrapKeyAsync(
            "oidc-enc:1", EncryptionAlgorithms.KeyManagement.RsaOaep256, new JsonWebTokenHeader(new JsonObject()),
            [1], TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.PreconditionFailed)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task DecryptAsync_Throws_WhenTheFailureIsOurs(HttpStatusCode status)
    {
        // Only a rejected ciphertext may become null, the seam's "did not decrypt". A throttled or sealed Vault
        // read as null would silently reject every encrypted token and blame the clients.
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            status, new { errors = new[] { "not a decryption failure" } }));

        await Assert.ThrowsAsync<KeyCustodianUnavailableException>(() => ClientOver(handler).UnwrapKeyAsync(
            "oidc-enc:1", EncryptionAlgorithms.KeyManagement.RsaOaep256, new JsonWebTokenHeader(new JsonObject()),
            [1], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AFailureThatNeverReachedVaultIsAlsoTemporary()
    {
        // A connection that could not be made says nothing about the request, and the transport's own exception
        // would escape to an endpoint that cannot read it.
        var handler = new StubHttpMessageHandler((_, _) => throw new HttpRequestException("no route to host"));

        var failure = await Assert.ThrowsAsync<KeyCustodianUnavailableException>(() => ClientOver(handler).SignAsync(
            "oidc-sign:1", SigningAlgorithms.RS256, [1], TestContext.Current.CancellationToken));

        Assert.IsType<HttpRequestException>(failure.InnerException);
    }

    [Fact]
    public async Task TheCallersOwnCancellationIsNotACustodianFailure()
    {
        // Cancelling is the caller getting what it asked for; reported as the custodian unavailable, a shutdown
        // would read as an outage.
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        var handler = new StubHttpMessageHandler((_, _) => throw new OperationCanceledException());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ClientOver(handler).SignAsync(
            "oidc-sign:1", SigningAlgorithms.RS256, [1], cancelled.Token));
    }

    [Fact]
    public async Task GetKeyVersionsAsync_RefusesAKeyTypeItCannotPublish()
    {
        // Transit may hold an ed25519 or symmetric key that cannot be published; the refusal names the type,
        // not leaving an import error far from the configuration that caused it.
        using var rsa = RSA.Create(2048);
        var handler = KeyResponse("ed25519", rsa.ExportSubjectPublicKeyInfoPem());

        var exception = await Assert.ThrowsAsync<NotSupportedException>(async () =>
        {
            await foreach (var _ in ClientOver(handler).GetKeyVersionsAsync(
                               "oidc-sign", TestContext.Current.CancellationToken))
            {
                // Enumerating is the act under test; the refusal arrives before any version is produced.
            }
        });

        Assert.Contains("ed25519", exception.Message);
    }

    // Transit has no key-agreement primitive. The refusal is a null: the algorithm is the sender's choice, and
    // a throw would let any sender cause a server fault.
    [Fact]
    public async Task AgreeKeyAsync_IsRefused_BecauseTransitHasNoAgreementPrimitive()
    {
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(HttpStatusCode.OK, new { }));
        var logger = new RecordingLogger<TransitCustodian>();

        var secret = await ClientOver(handler, logger).AgreeKeyAsync(
            "oidc-enc:1", EncryptionAlgorithms.KeyManagement.EcdhEs, new EllipticCurveJsonWebKey(),
            TestContext.Current.CancellationToken);

        Assert.Null(secret);
        Assert.Null(handler.LastRequest);

        // The refusal reaches the token's sender as nothing at all; the operator who published the key needs a
        // record naming the algorithm, or the failure reads as tokens encrypted to another key.
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogEvents.TransitCustodian.AlgorithmNotServed, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    // The algorithm is the sender's choice, so one Transit cannot serve reads as a token that does not open.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep)]
    public async Task DecryptAsync_RefusesAnAlgorithmTransitDoesNotServe_WithoutCallingTransit(string algorithm)
    {
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(HttpStatusCode.OK, new { }));
        var logger = new RecordingLogger<TransitCustodian>();

        var key = await ClientOver(handler, logger).UnwrapKeyAsync(
            "oidc-enc:1", algorithm, new JsonWebTokenHeader(new JsonObject()),
            [1], TestContext.Current.CancellationToken);

        Assert.Null(key);
        Assert.Null(handler.LastRequest);
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogEvents.TransitCustodian.AlgorithmNotServed, entry.EventId);
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_ImportsLatestVersion_OfAnRsaKey()
    {
        using var rsa = RSA.Create(2048);
        var expected = rsa.ExportParameters(false);
        var handler = KeyResponse("rsa-2048", rsa.ExportSubjectPublicKeyInfoPem());
        var client = ClientOver(handler);

        var key = await FirstPublicKeyAsync(client.GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken));

        var rsaKey = Assert.IsType<RsaJsonWebKey>(key);
        Assert.Equal(expected.Modulus, rsaKey.Modulus);
        Assert.False(rsaKey.HasPrivateKey);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_ImportsLatestVersion_OfAnEcKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = KeyResponse("ecdsa-p256", ecdsa.ExportSubjectPublicKeyInfoPem());
        var client = ClientOver(handler);

        var key = await FirstPublicKeyAsync(client.GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken));

        var ecKey = Assert.IsType<EllipticCurveJsonWebKey>(key);
        Assert.Equal("P-256", ecKey.Curve);
        Assert.False(ecKey.HasPrivateKey);
    }

    [Fact]
    public async Task GetKeyVersionsAsync_PublishesEveryVersion_WithVersionedKidsAndCreationTimes()
    {
        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK,
            new
            {
                data = new
                {
                    type = "rsa-2048",
                    latest_version = 2,
                    keys = new Dictionary<string, object>
                    {
                        ["1"] = new { public_key = rsa1.ExportSubjectPublicKeyInfoPem(), creation_time = "2026-01-01T00:00:00Z" },
                        ["2"] = new { public_key = rsa2.ExportSubjectPublicKeyInfoPem(), creation_time = "2026-02-01T00:00:00Z" },
                    },
                },
            }));
        var client = ClientOver(handler);

        var versions = new List<KeyVersion>();
        await foreach (var version in client.GetKeyVersionsAsync("oidc-sign", TestContext.Current.CancellationToken))
            versions.Add(version);

        Assert.Equal(2, versions.Count);
        var first = versions.Single(version => version.PublicKey.KeyId == "oidc-sign:1");
        var second = versions.Single(version => version.PublicKey.KeyId == "oidc-sign:2");
        Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), first.CreatedAt);
        Assert.Equal(new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero), second.CreatedAt);
        Assert.All(versions, version => Assert.IsType<RsaJsonWebKey>(version.PublicKey));
    }

    [Fact]
    public async Task SignAsync_RejectsKeyIdWithoutVersion()
    {
        var handler = new StubHttpMessageHandler((_, _) => StubHttpMessageHandler.Json(HttpStatusCode.OK, new { }));
        var client = ClientOver(handler);

        // A kid without the ":<version>" the enumeration stamps cannot address a Transit version, so it fails loud.
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.SignAsync("oidc-sign", SigningAlgorithms.RS256, [1], TestContext.Current.CancellationToken));

        Assert.Null(handler.LastRequest);
    }

    private static StubHttpMessageHandler KeyResponse(string keyType, string publicKeyPem)
        => new((_, _) => StubHttpMessageHandler.Json(
            HttpStatusCode.OK,
            new
            {
                data = new
                {
                    type = keyType,
                    latest_version = 1,
                    keys = new Dictionary<string, object>
                    {
                        ["1"] = new { public_key = publicKeyPem, creation_time = "2026-01-01T00:00:00Z" },
                    },
                },
            }));

    private static async Task<JsonWebKey> FirstPublicKeyAsync(IAsyncEnumerable<KeyVersion> versions)
    {
        await using var enumerator = versions.GetAsyncEnumerator();
        if (!await enumerator.MoveNextAsync())
            throw new InvalidOperationException("The custodian returned no key versions.");
        return enumerator.Current.PublicKey;
    }
}
