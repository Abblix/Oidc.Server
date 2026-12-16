// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Text;
using Abblix.Jwt;
using Abblix.Tests.Shared;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

// An issuer's endpoint is somebody else's infrastructure, so a host must be able to make the key-set fetch
// resilient with one ConfigureHttpClientDefaults call that names no client.
public class JwksFetchResilienceTests
{
    // Anchored on the resolver rather than on a handler read back by name, so a wrong JwksTransport.HttpClientName
    // fails here: the resolver would fetch through a client the stub never configured.
    [Fact]
    public async Task OneHostCall_MakesTheResolversKeySetFetchResilient()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();

        services.ConfigureHttpClientDefaults(builder => builder.AddResilienceOfATypicalHost());

        services.AddSecurityEvents();
        services.AddJwksKeyResolution();

        var issuer = new FlakyKeySetOrigin(failuresBeforeSuccess: 2);
        services.AddHttpClient(JwksTransport.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => issuer);

        await using var provider = services.BuildServiceProvider();
        var resolver = provider.GetRequiredService<IIssuerKeyResolver>();

        var keys = new List<JsonWebKey>();
        await foreach (var key in resolver.ResolveSigningKeysAsync(
                           "https://issuer.test", cancellationToken: TestContext.Current.CancellationToken))
        {
            keys.Add(key);
        }

        // The fetch completed, which it could only do after two failures were retried away.
        Assert.Empty(keys);
        Assert.Equal(3, issuer.Requests);
    }

    private sealed class FlakyKeySetOrigin(int failuresBeforeSuccess) : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests++;
            if (Requests <= failuresBeforeSuccess)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"keys":[]}""", Encoding.UTF8, "application/json"),
            });
        }
    }
}
