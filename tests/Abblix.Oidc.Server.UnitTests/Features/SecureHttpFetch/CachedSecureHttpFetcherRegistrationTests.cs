// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class CachedSecureHttpFetcherRegistrationTests
{
    private static readonly Uri KeySetUri = new("https://issuer.example.com/.well-known/jwks.json");

    private sealed class GatedHandler : HttpMessageHandler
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
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("key-set") };
        }
    }

    private static ServiceProvider Build(GatedHandler network, Action<IServiceCollection> register)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddMemoryCache();
        register(services);
        services.AddHttpClient(SecureFetchTransport.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => network);
        return services.BuildServiceProvider();
    }

    // Each resolution builds its own fetcher, so the fetch in flight has to be held by the container.
    [Fact]
    public async Task FetchersResolvedSeparately_ShareOneFetchOfTheSameUri()
    {
        var network = new GatedHandler();
        await using var provider = Build(network, services => services.AddSecureHttpFetch());

        var fetches = Enumerable.Range(0, 4)
            .Select(_ => provider.GetRequiredKeyedService<ISecureHttpFetcher>(KeySetOwners.Client))
            .Select(fetcher => fetcher.FetchAsync<string>(KeySetUri))
            .ToArray();
        network.Release.SetResult();

        foreach (var fetch in await Task.WhenAll(fetches))
            Assert.Equal("key-set", fetch.GetSuccess());
        Assert.Equal(1, network.Requests);
    }

    // Decorating twice would leave the inner fetcher asking the shared loader for the very load it is running.
    [Fact]
    public async Task RegisteringTheFeatureAgain_ConfiguresIt_AndTheFetchersStillFetch()
    {
        var network = new GatedHandler();
        await using var provider = Build(network, services => services
            .AddSecureHttpFetch()
            .AddSecureHttpFetch(fetch => fetch.RefetchInterval = TimeSpan.FromMinutes(7)));

        var fetcher = provider.GetRequiredKeyedService<ISecureHttpFetcher>(KeySetOwners.Client);
        var fetch = fetcher.FetchAsync<string>(KeySetUri);
        network.Release.SetResult();

        Assert.Equal("key-set", (await fetch).GetSuccess());
        Assert.Equal(1, network.Requests);
        Assert.Equal(TimeSpan.FromMinutes(7), provider.GetRequiredService<IOptions<SecureHttpFetchOptions>>().Value.RefetchInterval);
    }

    [Fact]
    public async Task RegisteringTheFeatureAgain_LeavesARefetchReachingTheUri()
    {
        var network = new GatedHandler();
        network.Release.SetResult();
        await using var provider = Build(network, services => services
            .AddSecureHttpFetch()
            .AddSecureHttpFetch(fetch => fetch.RefetchInterval = TimeSpan.FromMinutes(7)));

        var fetcher = provider.GetRequiredKeyedService<ISecureHttpFetcher>(KeySetOwners.Client);
        await fetcher.FetchAsync<string>(KeySetUri);
        await fetcher.FetchAsync<string>(KeySetUri, refetch: true);

        Assert.Equal(2, network.Requests);
    }

    // The cached fetchers read through the fetcher a host registered first, which holds copies of its own.
    [Fact]
    public async Task ARotatedKey_IsReadThroughTheFetcherAHostRegistered()
    {
        var hosts = new HostsCachingFetcher();
        var services = new ServiceCollection().AddLogging().AddMemoryCache().AddSingleton<ISecureHttpFetcher>(hosts);
        await using var provider = services.AddSecureHttpFetch().BuildServiceProvider();
        await ReadKeysAsync(refetch: false);

        var rotated = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        hosts.Published = new JsonWebKeySet([rotated.Sanitize(false)]);

        Assert.Equal([rotated.KeyId!], await ReadKeysAsync(refetch: true));
        return;

        async Task<string[]> ReadKeysAsync(bool refetch)
            => await provider
                .ResolveKeysAsync(null, KeySetUri, NullLogger.Instance, "client", KeySetOwners.Client, refetch)
                .Select(key => key.KeyId!)
                .ToArrayAsync(TestContext.Current.CancellationToken);
    }

    private sealed class HostsCachingFetcher : ISecureHttpFetcher
    {
        private object? _copy;

        public JsonWebKeySet Published { get; set; } =
            new([JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature).Sanitize(false)]);

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri) => FetchAsync<T>(uri, refetch: false);

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri, bool refetch)
        {
            if (refetch)
                _copy = null;
            _copy ??= Published;
            return Task.FromResult<Result<T, OidcError>>((T)_copy);
        }
    }
}
