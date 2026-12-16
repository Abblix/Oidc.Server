// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Validation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

// Only the public half reaches the host, so a token that verifies was signed by the custodian. This project must
// not reference the OIDC server: a transmitter that is not an OpenID Provider must not need it for this wiring.
public class CustodianHeldSigningTests
{
    private const string Issuer = "https://transmitter.example.com";
    private const string Audience = "https://receiver.example.com/events";
    private const string SessionRevoked = "https://transmitter.example.com/events/session-revoked";
    private const string SigningKeyName = "set-signing";

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1754040000);

    [Fact]
    public async Task ATransmitterSignsThroughTheCustodian_WithNoOidcServerInSight()
    {
        using var rsa = RSA.Create(2048);
        var custodian = new RsaCustodian(rsa, SigningKeyName);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.AddSingleton<IKeyCustodian>(custodian);

        // Deferred so the key source reads CustodianHeldKeys back from the container, proving the placement
        // registered it: a lambda closing over the literals would pass with that registration deleted.
        IServiceProvider? resolved = null;

        services.AddSecurityEvents(options => options.SigningKeySource = async cancellationToken =>
        {
            var provider = resolved!;

            var chosen = provider.GetRequiredService<CustodianHeldKeys>();
            var keyCustodian = provider.GetRequiredService<IKeyCustodian>();

            var versions = new List<KeyVersion>();
            await foreach (var version in keyCustodian.GetKeyVersionsAsync(chosen.SigningKeyName, cancellationToken))
                versions.Add(version);

            return versions
                .ProduceFirst(version => version.CreatedAt, Now, TimeSpan.FromHours(1))
                .Select(version => version.PublicKey with { Algorithm = chosen.SigningAlgorithm })
                .First();
        });

        services.RequireKeyPlacement().UseKeysInCustodian(
            new CustodianHeldKeys { SigningKeyName = SigningKeyName });

        var publicHalf = new RsaJsonWebKey { KeyId = SigningKeyName, Algorithm = SigningAlgorithms.RS256 }
            .Apply(rsa.ExportParameters(false));
        services.AddSingleton<IIssuerKeyResolver>(new FixedKeyResolver(publicHalf));

        services.AddSecurityEventValidationProfile("test", profile => profile.UseDefaultPipeline());
        await using var host = services.BuildServiceProvider();
        resolved = host;

        // Startup validation is satisfied: the guard the custodian registration armed has an answer.
        await host.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken);

        var compact = await new SecurityEventTokenBuilder()
            .WithIssuer(Issuer)
            .WithJwtId("jti-custodian-1")
            .WithIssuedAt(Now)
            .WithAudience(Audience)
            .WithEvent(SessionRevoked, new JsonObject { ["reason"] = "operator" })
            .SignAsync(host.GetRequiredService<ISecurityEventTokenSigner>(), TestContext.Current.CancellationToken);

        Assert.Equal(1, custodian.SignatureCount);

        var result = await host.GetRequiredKeyedService<ISecurityEventTokenValidator>("test").ValidateAsync(
            compact,
            new SecurityEventTokenValidationOptions
            {
                ExpectedAudience = Audience,
                ExpectedIssuers = [Issuer],
            },
            TestContext.Current.CancellationToken);

        Assert.False(result.TryGetFailure(out var error), error?.Description);
    }

    // The private parameters are never exported, so nothing the container can reach carries them.
    private sealed class RsaCustodian(RSA rsa, string signingKeyName) : IKeyCustodian
    {
        public bool ServesKeyManagement(string algorithm) => true;

        public int SignatureCount { get; private set; }

        public Task<byte[]> SignAsync(
            string keyId, string algorithm, byte[] data, CancellationToken cancellationToken)
        {
            Assert.Equal(SigningAlgorithms.RS256, algorithm);
            Assert.Equal(signingKeyName, keyId);
            SignatureCount++;

            return Task.FromResult(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        public Task<byte[]?> UnwrapKeyAsync(
            string keyId,
            string algorithm,
            JsonWebTokenHeader header,
            byte[] encryptedKey,
            CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<byte[]?> AgreeKeyAsync(
            string keyId, string algorithm, JsonWebKey ephemeralPublicKey, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public async IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(
            string keyName,
            [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.Yield();

            yield return new KeyVersion(
                new RsaJsonWebKey { KeyId = keyName }.Apply(rsa.ExportParameters(false)),
                Now.AddDays(-1));
        }
    }

    private sealed class FixedKeyResolver(params JsonWebKey[] keys) : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer,
            string? keyId = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            foreach (var key in keys)
                yield return key;
        }
    }
}
