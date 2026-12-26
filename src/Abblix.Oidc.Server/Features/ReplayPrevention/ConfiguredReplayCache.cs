// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.SecurityEvents.Delivery;

namespace Abblix.Oidc.Server.Features.ReplayPrevention;

/// <summary>
/// The server's replay cache: the storage primitive from Abblix.JWT wearing this deployment's
/// policy - the configured clock skew on top of every retention window, and the log events an
/// operator's runbook keys off.
/// </summary>
/// <remarks>
/// The retention is the WIDEST window in which the thing an entry names could still be accepted,
/// which is the LARGER of the two answers rather than whichever one is set. An entry must outlive
/// that window, because a reservation that expires first is a replay hole rather than a tidy cache.
///
/// It deliberately does not read the CLIENT's profile. Nothing here knows which client a
/// reservation belongs to, and a profile is a property of the client: one that opted out of a bounding profile
/// is accepted for longer than the deployment's own profile would suggest, so retaining for the
/// deployment's window alone would leave exactly that client replayable in the gap. Over-retention
/// costs an entry held a while longer and cannot be a hole, which is what settles the direction to
/// err in.
/// </remarks>
/// <param name="logger">Records what happens to each identifier.</param>
/// <param name="inner">The storage the reservation actually lands in.</param>
/// <param name="options">Where the clock skew is read from, re-read per call so a live
/// configuration change takes effect without a restart.</param>
internal sealed partial class ConfiguredReplayCache(
    ILogger<ConfiguredReplayCache> logger,
    IReplayCache inner,
    IOptionsMonitor<OidcOptions> options) : IReplayCache
{
    /// <summary>
    /// How long an identifier is remembered when its token names no expiry. RFC 7523 Section 3
    /// makes "exp" REQUIRED in an assertion, so this is the fallback for a token that arrived
    /// without one rather than a window anything is designed around.
    /// </summary>
    internal static readonly TimeSpan DefaultExpiration = TimeSpan.FromHours(1);

    /// <summary>
    /// Whether an identifier can be held for as long as a token expiring at <paramref name="expiresAt"/> is accepted.
    /// </summary>
    /// <param name="expiresAt">When the token expires.</param>
    /// <param name="options">Where the clock skew is read from.</param>
    internal static bool CanHoldPast(DateTimeOffset expiresAt, JwtBearerOptions options)
        => ReplayIdentifier.CanOutlast(expiresAt, WidestSkew(options));

    /// <inheritdoc />
    public async Task<bool> TryReserveAsync(
        string identifier,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        var skewed = expiresAt + WidestSkew(options.CurrentValue.JwtBearer);

        if (!await inner.TryReserveAsync(identifier, skewed, cancellationToken))
        {
            LogReplayDetected(identifier);
            return false;
        }

        LogMarkedAsUsed(identifier, skewed);
        return true;
    }

    /// <inheritdoc />
    public async Task ReleaseAsync(string identifier, CancellationToken cancellationToken = default)
    {
        await inner.ReleaseAsync(identifier, cancellationToken);
        LogReleased(identifier);
    }

    private static TimeSpan WidestSkew(JwtBearerOptions options)
    {
        // The LARGER window: the bearer grant honours the configured skew, client assertions only the profile's.
        // Under-retention is a replay hole, over-retention only holds an entry longer.
        var unprofiled = SecurityProfileRequirements.Resolve(ClientSecurityProfile.None);
        var configured = options.ClockSkew ?? TimeSpan.Zero;
        return configured < unprofiled.DefaultClockSkew.Past ? unprofiled.DefaultClockSkew.Past : configured;
    }
}
