// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Globalization;
using System.Text;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// Section 11.9: the metadata is cached as HTTP caches it (RFC 9111 section 4.2).
public sealed class AuthZenMetadataCachingTests
{
    private const string Identifier = "https://pdp.example.com";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static readonly DateTimeOffset Sent = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Theory]
    // Age counts against max-age, and never below zero.
    [InlineData("max-age=60", "30", null, null, 20, 1)]
    [InlineData("max-age=60", "30", null, null, 30, 2)]
    [InlineData("max-age=60", "3600", null, null, 0, 2)]
    // Age alone says nothing of the lifetime: the default one stays.
    [InlineData(null, "3600", null, null, 3599, 1)]
    // Without max-age, Expires against Date decides, less the age.
    [InlineData(null, null, 0, 60, 59, 1)]
    [InlineData(null, null, 0, 60, 60, 2)]
    [InlineData(null, "40", 0, 60, 20, 2)]
    [InlineData("public", null, 0, 60, 60, 2)]
    [InlineData(null, null, 100, 60, 0, 2)]
    // max-age wins over Expires.
    [InlineData("max-age=120", null, 0, 60, 90, 1)]
    // Without a date the answer is dated when it arrived.
    [InlineData(null, null, null, 0, 0, 2)]
    public async Task FreshnessOfTheDocument_FollowsItsHeaders(
        string? cacheControl, string? age, int? date, int? expires, int later, int fetches)
    {
        var time = new FakeTimeProvider(Sent);
        var server = Serving(response =>
        {
            if (cacheControl is not null)
                response.Headers.TryAddWithoutValidation("Cache-Control", cacheControl);
            if (age is not null)
                response.Headers.TryAddWithoutValidation("Age", age);
            if (date is not null)
                response.Headers.Date = Sent.AddSeconds(date.Value);
            if (expires is not null)
                response.Content.Headers.Expires = Sent.AddSeconds(expires.Value);
        });

        Assert.Equal(fetches, await FetchTwiceAsync(server, time, TimeSpan.FromSeconds(later)));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("tomorrow")]
    public async Task InvalidExpires_IsAlreadyStale(string expires)
    {
        var server = Serving(response => response.Content.Headers.TryAddWithoutValidation("Expires", expires));

        Assert.Equal(2, await FetchTwiceAsync(server, new FakeTimeProvider(Sent), TimeSpan.Zero));
    }

    // A server whose clock runs ahead dates the answer after it arrives.
    [Fact]
    public async Task InvalidExpires_DatedAheadOfTheClock_IsStale_AndNotAFailure()
    {
        var server = Serving(response =>
        {
            response.Headers.Date = Sent.AddMinutes(5);
            response.Content.Headers.TryAddWithoutValidation("Expires", "0");
        });

        Assert.Equal(2, await FetchTwiceAsync(server, new FakeTimeProvider(Sent), TimeSpan.Zero));
    }

    [Theory]
    [InlineData(59, 1)]
    [InlineData(61, 2)]
    public async Task ExpiresWithoutDate_IsMeasuredFromArrival(int later, int fetches)
    {
        var server = Serving(response => response.Content.Headers.Expires = Sent.AddSeconds(60));

        Assert.Equal(fetches, await FetchTwiceAsync(server, new FakeTimeProvider(Sent), TimeSpan.FromSeconds(later)));
    }

    [Fact]
    public async Task ExpiresFarInTheFuture_IsReused_ForNoLongerThanTheLongestLifetime()
    {
        var time = new FakeTimeProvider(Sent);
        var server = Serving(response =>
        {
            response.Headers.Date = DateTimeOffset.UnixEpoch;
            response.Content.Headers.Expires = DateTimeOffset.MaxValue;
        });

        Assert.Equal(1, await FetchTwiceAsync(server, time, TimeSpan.FromDays(364)));
        Assert.Equal(2, await FetchTwiceAsync(Serving(response =>
        {
            response.Headers.Date = DateTimeOffset.UnixEpoch;
            response.Content.Headers.Expires = DateTimeOffset.MaxValue;
        }), new FakeTimeProvider(Sent), TimeSpan.FromDays(366)));
    }

    [Fact]
    public async Task DocumentBehindAByteOrderMark_IsRead()
    {
        var server = new ScriptedDecisionPoint().Does(_ => Task.FromResult(new HttpResponseMessage
        {
            Content = new ByteArrayContent(
            [
                .. Encoding.UTF8.Preamble,
                .. Encoding.UTF8.GetBytes(
                    """{"policy_decision_point": "https://pdp.example.com", "access_evaluation_endpoint": "https://pdp.example.com/e"}"""),
            ]),
        }));
        await using var services = server.Services(options => options.PolicyDecisionPoint = Identifier);

        var outcome = await services.GetRequiredService<IAuthZenDiscovery>().DiscoverAsync(Cancellation);

        Assert.IsType<AuthZenMetadata>(outcome.Value);
    }

    private static ScriptedDecisionPoint Serving(Action<HttpResponseMessage> dress)
    {
        var server = new ScriptedDecisionPoint();
        for (var fetch = 0; fetch < 2; fetch++)
        {
            server.Does(_ =>
            {
                var response = new HttpResponseMessage
                {
                    Content = new StringContent(string.Format(
                        CultureInfo.InvariantCulture,
                        """{{"policy_decision_point": "{0}", "access_evaluation_endpoint": "{0}/e"}}""",
                        Identifier)),
                };
                dress(response);
                return Task.FromResult(response);
            });
        }

        return server;
    }

    private static async Task<int> FetchTwiceAsync(ScriptedDecisionPoint server, FakeTimeProvider time, TimeSpan later)
    {
        await using var services = server.Services(options => options.PolicyDecisionPoint = Identifier, time);
        var discovery = services.GetRequiredService<IAuthZenDiscovery>();

        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);
        time.Advance(later);
        Assert.IsType<AuthZenMetadata>((await discovery.DiscoverAsync(Cancellation)).Value);

        return server.Received.Count;
    }
}
