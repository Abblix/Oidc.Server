// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;

namespace Abblix.AuthZen.Client;

internal sealed class AuthZenDiscovery(
    IHttpClientFactory clients,
    MetadataReader reader,
    AuthZenClientSettings settings,
    TimeProvider time) : IAuthZenDiscovery
{
    private readonly Lock _gate = new();

    private Held? _held;
    private Task<AuthZenDiscoveryOutcome>? _fetching;

    public async Task<AuthZenDiscoveryOutcome> DiscoverAsync(CancellationToken cancellationToken = default)
    {
        var identifier = settings.Options.PolicyDecisionPoint
            ?? throw new InvalidOperationException(
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.PolicyDecisionPoint)} is not configured.");

        Task<AuthZenDiscoveryOutcome> fetching;
        lock (_gate)
        {
            if (Fresh() is { } held)
                return held;

            // One fetch serves every caller waiting for it, so no caller's cancellation may end it.
            if (_fetching is null or { IsCompleted: true })
                _fetching = Task.Run(() => FetchAsync(identifier), CancellationToken.None);

            fetching = _fetching;
        }

        return await fetching.WaitAsync(cancellationToken);
    }

    private AuthZenMetadata? Fresh() => _held is { } held && time.GetUtcNow() < held.Until ? held.Metadata : null;

    private async Task<AuthZenDiscoveryOutcome> FetchAsync(string identifier)
    {
        using var deadline = new CancellationTokenSource(settings.Options.Timeout, time);
        using var client = clients.CreateClient(settings.MetadataClientName);

        try
        {
            using var response = await client.GetAsync(MetadataAddress.Of(identifier), deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK)
                return new AuthZenUndiscovered($"The metadata was answered with status {(int)response.StatusCode}.");

            await using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
            return await reader.ReadAsync(body) switch
            {
                AuthZenUndiscovered refused => refused,
                UsableMetadata usable => Hold(usable, LifetimeOf(response)),
            };
        }
        catch (OperationCanceledException exception)
        {
            return new AuthZenUndiscovered("The metadata was not answered in time.", exception);
        }
        catch (HttpRequestException exception)
        {
            return new AuthZenUndiscovered("The metadata could not be fetched.", exception);
        }
    }

    private AuthZenMetadata Hold(UsableMetadata usable, TimeSpan lifetime)
    {
        var until = time.GetUtcNow() + lifetime;
        if (usable.ExpiresAt is { } expiry && expiry < until)
            until = expiry;

        lock (_gate)
            _held = new Held(usable.Metadata, until);

        return usable.Metadata;
    }

    // Section 11.9: normal HTTP caching applies (RFC 9111 section 4.2).
    private TimeSpan LifetimeOf(HttpResponseMessage response)
    {
        var cacheControl = response.Headers.CacheControl;
        if (cacheControl is { NoStore: true } or { NoCache: true })
            return TimeSpan.Zero;

        if (cacheControl?.MaxAge is { } maxAge)
            return Remaining(maxAge);

        // The property reads a date that cannot be parsed, such as 0, as long past, which is what section 5.3 asks.
        return response.Content.Headers.Expires is { } expires
            ? Remaining(expires - (response.Headers.Date ?? time.GetUtcNow()))
            : settings.Options.MetadataLifetime;

        TimeSpan Remaining(TimeSpan freshness)
        {
            var left = freshness - (response.Headers.Age ?? TimeSpan.Zero);
            return TimeSpan.FromTicks(Math.Clamp(left.Ticks, 0, AuthZenClientOptions.LongestMetadataLifetime.Ticks));
        }
    }

    private sealed record Held(AuthZenMetadata Metadata, DateTimeOffset Until);
}
