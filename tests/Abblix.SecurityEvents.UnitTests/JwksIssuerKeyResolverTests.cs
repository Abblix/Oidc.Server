// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents.Infrastructure;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

public class JwksIssuerKeyResolverTests
{
    private const string Issuer = "https://issuer.example.com";

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1754040000);

    private sealed class CountingJwksHandler(Func<JsonWebKeySet> keySet) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(keySet()),
            });
        }
    }

    private sealed class DiscoveringHandler(
        Uri discoveryUri,
        Uri jwksUri,
        JsonWebKeySet keySet,
        string? declaredIssuer = null) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Add(uri);

            if (uri == discoveryUri)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new JsonObject
                    {
                        ["issuer"] = declaredIssuer ?? Issuer,
                        ["jwks_uri"] = jwksUri.AbsoluteUri,
                    }),
                });
            }

            if (uri == jwksUri)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(keySet),
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class StaticJsonHandler(JsonObject document) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(document),
            });
        }
    }

    private sealed class SingleClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static JwksIssuerKeyResolver Resolver(
        HttpMessageHandler handler,
        TimeProvider clock,
        JwksKeyResolutionOptions? options = null)
        => new(new SingleClientFactory(handler), clock, Options.Create(options ?? new JwksKeyResolutionOptions()));

    private static async Task<List<JsonWebKey>> Resolve(
        JwksIssuerKeyResolver resolver,
        string? keyId = null,
        string? issuer = null)
    {
        var keys = new List<JsonWebKey>();
        await foreach (var key in resolver.ResolveSigningKeysAsync(
                           issuer ?? Issuer, keyId, TestContext.Current.CancellationToken))
        {
            keys.Add(key);
        }

        return keys;
    }

    [Fact]
    public async Task FirstResolution_FetchesTheWellKnownDocument()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var keys = await Resolve(Resolver(handler, new FakeTimeProvider(Now)));

        var request = Assert.Single(handler.Requests);
        Assert.Equal(new Uri("https://issuer.example.com/.well-known/jwks.json"), request);
        Assert.Equal(key.KeyId, Assert.Single(keys).KeyId);
    }

    // The keys come from the published "jwks_uri": a guessed location goes stale when the provider moves its keys,
    // and every token then fails signature verification.
    [Fact]
    public async Task WithDiscoveryEnabled_TheKeysComeFromTheAddressTheIssuerPublishes()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var discoveryUri = new Uri($"{Issuer}/.well-known/openid-configuration");
        var jwksUri = new Uri("https://keys.example.net/tenants/7/signing-keys");
        var handler = new DiscoveringHandler(discoveryUri, jwksUri, new JsonWebKeySet([key]));

        var keys = await Resolve(Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions { UseDiscoveryDocument = true }));

        Assert.Equal([discoveryUri, jwksUri], handler.Requests);
        Assert.Equal(key.KeyId, Assert.Single(keys).KeyId);
    }

    // A host turns discovery on to stop guessing: falling back to the convention would surface much later, as
    // signatures that stop verifying.
    [Fact]
    public async Task ADiscoveryDocumentWithoutAKeyAddress_FailsNamingTheOption()
    {
        var discoveryUri = new Uri($"{Issuer}/.well-known/openid-configuration");
        var handler = new StaticJsonHandler(new JsonObject { ["issuer"] = Issuer });

        var resolver = Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions { UseDiscoveryDocument = true });

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Resolve(resolver));

        Assert.Contains(discoveryUri.AbsoluteUri, error.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(JwksKeyResolutionOptions.UseDiscoveryDocument), error.Message, StringComparison.Ordinal);

        // Positive form on purpose: "nothing ending in jwks.json was requested" also passes when nothing was
        // requested at all, or when the convention is respelled.
        Assert.Equal(discoveryUri, Assert.Single(handler.Requests));
    }

    // Discovery replaces the guess that follows the map and the selectors, not the host's own statement.
    [Fact]
    public async Task ANamedEntry_Wins_OverDiscovery()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var named = new Uri("https://keys.example.org/named");
        var handler = new DiscoveringHandler(
            new Uri($"{Issuer}/.well-known/openid-configuration"),
            named,
            new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions { UseDiscoveryDocument = true };
        options.JwksUris[Issuer] = named;

        var keys = await Resolve(Resolver(handler, new FakeTimeProvider(Now), options));

        Assert.Equal(named, Assert.Single(handler.Requests));
        Assert.Equal(key.KeyId, Assert.Single(keys).KeyId);
    }

    // RFC 8414 Section 3.3: a document asserting another issuer MUST NOT be used. Otherwise one served on another
    // issuer's path, or reached by a redirect, silently chooses this issuer's keys.
    [Fact]
    public async Task ADocumentAssertingAnotherIssuer_IsRefused()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var discoveryUri = new Uri($"{Issuer}/.well-known/openid-configuration");
        var handler = new DiscoveringHandler(
            discoveryUri,
            new Uri("https://keys.example.net/keys"),
            new JsonWebKeySet([key]),
            declaredIssuer: "https://other.example.com");

        var resolver = Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions { UseDiscoveryDocument = true });

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Resolve(resolver));

        Assert.Contains("https://other.example.com", error.Message, StringComparison.Ordinal);
        Assert.Contains(Issuer, error.Message, StringComparison.Ordinal);

        // Refused before the key set was fetched: the document decides which keys are trusted, so
        // a rejected document must not still have chosen them.
        Assert.Equal(discoveryUri, Assert.Single(handler.Requests));
    }

    // The loopback exemption is for addresses this host chose: a document-chosen one would let an HTTPS issuer aim
    // blind cleartext requests at the receiver's own loopback.
    [Fact]
    public async Task ADiscoveredLoopbackAddress_IsRefused_WhenTheIssuerIsNot()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var discoveryUri = new Uri($"{Issuer}/.well-known/openid-configuration");
        var handler = new DiscoveringHandler(
            discoveryUri,
            new Uri("http://127.0.0.1:8200/v1/secret/keys"),
            new JsonWebKeySet([key]));

        var resolver = Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions { UseDiscoveryDocument = true });

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Resolve(resolver));

        Assert.Contains("cleartext", error.Message, StringComparison.Ordinal);
        Assert.Equal(discoveryUri, Assert.Single(handler.Requests));
    }

    // The discovery document names the key set, so substituting it substitutes the keys: cleartext is refused
    // before any request leaves.
    [Fact]
    public async Task ACleartextIssuer_IsRefused_BeforeTheDocumentIsFetched()
    {
        var handler = new StaticJsonHandler(new JsonObject { ["issuer"] = "http://issuer.example.com" });

        var resolver = Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions { UseDiscoveryDocument = true });

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => Resolve(resolver, issuer: "http://issuer.example.com"));

        Assert.Contains("cleartext", error.Message, StringComparison.Ordinal);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task SecondResolution_WithinTheLifetime_AnswersFromCache()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));
        var resolver = Resolver(handler, new FakeTimeProvider(Now));

        await Resolve(resolver);
        await Resolve(resolver, key.KeyId);

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task ExpiredCache_Refetches()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));
        var clock = new FakeTimeProvider(Now);
        var resolver = Resolver(handler, clock, new JwksKeyResolutionOptions
        {
            CacheLifetime = TimeSpan.FromMinutes(15),
        });

        await Resolve(resolver);
        clock.Advance(TimeSpan.FromMinutes(16));
        await Resolve(resolver);

        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task UnseenKeyIdentifier_ForcesOneRefetch_AndTheCooldownStopsTheNext()
    {
        // After a rotation the new "kid" is noticed before the cache expires, but once per cooldown window, so a
        // flood of bogus identifiers cannot drive traffic to the issuer.
        var oldKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var newKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var served = new JsonWebKeySet([oldKey]);
        var handler = new CountingJwksHandler(() => served);
        var clock = new FakeTimeProvider(Now);
        var resolver = Resolver(handler, clock, new JwksKeyResolutionOptions
        {
            CacheLifetime = TimeSpan.FromMinutes(15),
            RolloverRefetchCooldown = TimeSpan.FromSeconds(30),
        });

        await Resolve(resolver);
        Assert.Single(handler.Requests);

        // The issuer rotates; the receiver's next token names the new key after the cooldown.
        served = new JsonWebKeySet([oldKey, newKey]);
        clock.Advance(TimeSpan.FromSeconds(31));

        var keys = await Resolve(resolver, newKey.KeyId);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Contains(keys, key => key.KeyId == newKey.KeyId);

        // A bogus identifier right after the refetch stays inside the cooldown: cache answers.
        await Resolve(resolver, "kid-that-exists-nowhere");
        Assert.Equal(2, handler.Requests.Count);
    }

    // Holds every request until released, so later resolutions arrive while the first fetch is in flight.
    private sealed class GatedJwksHandler(JsonWebKeySet keySet) : HttpMessageHandler
    {
        private int _requests;

        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Requests => Volatile.Read(ref _requests);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            await Release.Task;

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(keySet) };
        }
    }

    private sealed class FailingHandler : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }

    [Fact]
    public async Task ResolutionsArrivingTogether_FetchTheDocumentOnce()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new GatedJwksHandler(new JsonWebKeySet([key]));
        var resolver = Resolver(handler, new FakeTimeProvider(Now));

        // Every resolution has asked before the issuer answers
        var resolutions = Enumerable.Range(0, 16)
            .Select(_ => Resolve(resolver, "kid-that-exists-nowhere"))
            .ToArray();
        handler.Release.SetResult();

        Assert.All(await Task.WhenAll(resolutions), keys => Assert.Equal(key.KeyId, Assert.Single(keys).KeyId));
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task AResolutionGivingUp_DoesNotFailTheFetchForTheOthers()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new GatedJwksHandler(new JsonWebKeySet([key]));
        var resolver = Resolver(handler, new FakeTimeProvider(Now));
        using var givingUp = new CancellationTokenSource();

        var abandoned = resolver.ResolveSigningKeysAsync(Issuer, null, givingUp.Token)
            .GetAsyncEnumerator(givingUp.Token).MoveNextAsync().AsTask();
        var waiting = Resolve(resolver);
        await givingUp.CancelAsync();
        handler.Release.SetResult();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned);
        Assert.Equal(key.KeyId, Assert.Single(await waiting).KeyId);
        Assert.Equal(1, handler.Requests);
    }

    // A key the issuer removed stops verifying when the host said it would, not when the cooldown ends.
    [Fact]
    public async Task ACacheLifetimeShorterThanTheCooldown_StillRefetchesOnExpiry()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));
        var clock = new FakeTimeProvider(Now);
        var resolver = Resolver(handler, clock, new JwksKeyResolutionOptions
        {
            CacheLifetime = TimeSpan.FromSeconds(5),
            RolloverRefetchCooldown = TimeSpan.FromSeconds(30),
        });

        await Resolve(resolver);
        clock.Advance(TimeSpan.FromSeconds(6));
        await Resolve(resolver);

        Assert.Equal(2, handler.Requests.Count);
    }

    // An issuer that is down is not asked again by every token.
    [Fact]
    public async Task AFailedFetch_IsNotRepeatedWithinTheCooldown()
    {
        var handler = new FailingHandler();
        var clock = new FakeTimeProvider(Now);
        var resolver = Resolver(handler, clock, new JwksKeyResolutionOptions
        {
            RolloverRefetchCooldown = TimeSpan.FromSeconds(30),
        });

        await Assert.ThrowsAsync<HttpRequestException>(() => Resolve(resolver));
        await Assert.ThrowsAsync<HttpRequestException>(() => Resolve(resolver));
        Assert.Equal(1, handler.Requests);

        clock.Advance(TimeSpan.FromSeconds(30));
        await Assert.ThrowsAsync<HttpRequestException>(() => Resolve(resolver));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task KnownKeyIdentifier_NeverRefetches()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));
        var clock = new FakeTimeProvider(Now);
        var resolver = Resolver(handler, clock);

        await Resolve(resolver);
        clock.Advance(TimeSpan.FromMinutes(5));
        await Resolve(resolver, key.KeyId);

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task UriSelector_Overrides_TheWellKnownConvention()
    {
        // A Shared Signals transmitter advertises its jwks_uri in ssf-configuration; that value,
        // not the convention, is authoritative for it.
        var advertised = new Uri("https://issuer.example.com/ssf/jwks");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        await Resolve(Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions().AddJwksUriSelector(_ => advertised)));

        Assert.Equal(advertised, Assert.Single(handler.Requests));
    }

    [Fact]
    public async Task ANamedEntry_Overrides_TheWellKnownConvention()
    {
        var mapped = new Uri("https://issuer.example.com/.well-known/jwks");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions();
        options.JwksUris[Issuer] = mapped;

        await Resolve(Resolver(handler, new FakeTimeProvider(Now), options));

        Assert.Equal(mapped, Assert.Single(handler.Requests));
    }

    [Fact]
    public async Task TwoNamedIssuers_DoNotDisplaceEachOther()
    {
        var ours = new Uri("https://issuer.example.com/keys");
        var theirs = new Uri("https://transmitter.example.com/ssf/jwks");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions();
        options.JwksUris[Issuer] = ours;
        options.JwksUris["https://transmitter.example.com"] = theirs;

        var resolver = Resolver(handler, new FakeTimeProvider(Now), options);
        await Resolve(resolver);
        await foreach (var _ in resolver.ResolveSigningKeysAsync(
                           "https://transmitter.example.com", null, TestContext.Current.CancellationToken))
        {
            // Draining the sequence is what performs the fetch; the keys themselves are not the point.
        }

        Assert.Equal([ours, theirs], handler.Requests);
    }

    // A selector declines an issuer with null: a throw would cut off the fallback for every other issuer.
    [Fact]
    public async Task ASelectorAnsweringNull_FallsThroughToTheConvention()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        await Resolve(Resolver(
            handler,
            new FakeTimeProvider(Now),
            new JwksKeyResolutionOptions().AddJwksUriSelector(_ => null)));

        Assert.Equal(new Uri($"{Issuer}/.well-known/jwks.json"), Assert.Single(handler.Requests));
    }

    // The map lookup and the well-known address must agree on a trailing slash: a map miss does not fail, it falls
    // through to the convention, which may serve keys that verify nothing this issuer signed.
    [Theory]
    [InlineData("https://issuer.example.com/", "https://issuer.example.com")]
    [InlineData("https://issuer.example.com", "https://issuer.example.com/")]
    public async Task ATrailingSlash_DoesNotDecideWhichDocumentIsRead(string mapKey, string tokenIssuer)
    {
        var mapped = new Uri("https://issuer.example.com/keys");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions();
        options.JwksUris[mapKey] = mapped;

        var resolver = Resolver(handler, new FakeTimeProvider(Now), options);
        await foreach (var _ in resolver.ResolveSigningKeysAsync(
                           tokenIssuer, null, TestContext.Current.CancellationToken))
        {
            // Draining the sequence is what performs the fetch; the keys themselves are not the point.
        }

        Assert.Equal(mapped, Assert.Single(handler.Requests));
    }

    [Fact]
    public async Task TwoSelectors_BothAnswer_InTheOrderTheyWereAdded()
    {
        var ours = new Uri("https://issuer.example.com/keys");
        var theirs = new Uri("https://transmitter.example.com/ssf/jwks");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions()
            .AddJwksUriSelector(issuer => issuer == Issuer ? ours : null)
            .AddJwksUriSelector(issuer => issuer == "https://transmitter.example.com" ? theirs : null);

        var resolver = Resolver(handler, new FakeTimeProvider(Now), options);
        await Resolve(resolver);
        await foreach (var _ in resolver.ResolveSigningKeysAsync(
                           "https://transmitter.example.com", null, TestContext.Current.CancellationToken))
        {
            // Draining the sequence is what performs the fetch; the keys themselves are not the point.
        }

        Assert.Equal([ours, theirs], handler.Requests);
    }

    // The document behind a mapped address decides which signatures verify, so its transport is part of the trust
    // whatever named it.
    [Fact]
    public async Task AMappedCleartextAddress_IsRefused()
    {
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([]));
        var options = new JwksKeyResolutionOptions();
        options.JwksUris[Issuer] = new Uri("http://issuer.example.com/keys");

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(
            () => Resolve(Resolver(handler, new FakeTimeProvider(Now), options)));

        Assert.Contains("cleartext", failure.Message, StringComparison.Ordinal);
        Assert.Empty(handler.Requests);
    }

    // Loopback stays reachable over cleartext for local development. The control for
    // AMappedCleartextAddress_IsRefused, which would also pass if every mapped address were refused.
    [Fact]
    public async Task AMappedLoopbackAddress_IsAllowed()
    {
        var mapped = new Uri("http://localhost:5001/keys");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions();
        options.JwksUris[Issuer] = mapped;

        await Resolve(Resolver(handler, new FakeTimeProvider(Now), options));

        Assert.Equal(mapped, Assert.Single(handler.Requests));
    }

    [Fact]
    public async Task ANamedEntry_IsConsultedBeforeTheSelector()
    {
        var mapped = new Uri("https://issuer.example.com/keys");
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));

        var options = new JwksKeyResolutionOptions()
            .AddJwksUriSelector(_ => new Uri("https://issuer.example.com/from-selector"));
        options.JwksUris[Issuer] = mapped;

        await Resolve(Resolver(handler, new FakeTimeProvider(Now), options));

        Assert.Equal(mapped, Assert.Single(handler.Requests));
    }

    [Fact]
    public async Task EncryptionKeys_DoNotAnswerASigningQuestion()
    {
        var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var encryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([signingKey, encryptionKey]));

        var keys = await Resolve(Resolver(handler, new FakeTimeProvider(Now)));

        Assert.Equal(signingKey.KeyId, Assert.Single(keys).KeyId);
    }

    [Fact]
    public async Task CleartextHttpIssuer_IsRefusedBeforeAnyRequestLeaves()
    {
        // Over cleartext a path-sitting attacker substitutes a key and forges tokens. The refusal must come before
        // the request: a fetch that leaks and then fails has already spoken.
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([]));
        var resolver = Resolver(handler, new FakeTimeProvider(Now));

        var error = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await foreach (var key in resolver.ResolveSigningKeysAsync(
                               "http://issuer.example.com",
                               cancellationToken: TestContext.Current.CancellationToken))
            {
                Assert.Fail($"No key should resolve over cleartext HTTP, yet '{key.KeyId}' did.");
            }
        });

        Assert.Contains("cleartext", error.Message);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task LoopbackHttpIssuer_StaysAvailableForLocalDevelopment()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var handler = new CountingJwksHandler(() => new JsonWebKeySet([key]));
        var resolver = Resolver(handler, new FakeTimeProvider(Now));

        var keys = new List<JsonWebKey>();
        await foreach (var resolved in resolver.ResolveSigningKeysAsync(
                           "http://localhost:5000",
                           cancellationToken: TestContext.Current.CancellationToken))
        {
            keys.Add(resolved);
        }

        Assert.Equal(new Uri("http://localhost:5000/.well-known/jwks.json"), Assert.Single(handler.Requests));
        Assert.Equal(key.KeyId, Assert.Single(keys).KeyId);
    }
}
