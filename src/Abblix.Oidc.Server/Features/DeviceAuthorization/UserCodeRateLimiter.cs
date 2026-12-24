// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Storages.Proto;
using Abblix.Utils;
using Google.Protobuf.WellKnownTypes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.DeviceAuthorization;

/// <summary>
/// Implements rate limiting for user code verification attempts to prevent brute force attacks.
/// Uses exponential backoff and per-IP rate limiting as recommended by RFC 8628 Section 5.1.
/// </summary>
/// <param name="logger">Logger for security events.</param>
/// <param name="storage">The storage service for persisting rate limit state.</param>
/// <param name="keyFactory">The factory for generating storage keys.</param>
/// <param name="timeProvider">Provides access to the current time.</param>
/// <param name="options">Configuration options containing device authorization settings.</param>
/// <param name="fingerprints">Names a user code in a record by its fingerprint. Without it the fingerprints of
/// this component match only one another.</param>
public partial class UserCodeRateLimiter(
    ILogger<UserCodeRateLimiter> logger,
    IEntityStorage storage,
    IEntityStorageKeyFactory keyFactory,
    TimeProvider timeProvider,
    IOptions<OidcOptions> options,
    CredentialFingerprints? fingerprints = null) : IUserCodeRateLimiter
{
    private readonly CredentialFingerprints _fingerprints = fingerprints ?? new CredentialFingerprints();

    // Static, so that every instance in the process counts under one gate
    private static readonly StripedGate Gate = new();

    /// <inheritdoc />
    public async Task<Result<bool, TimeSpan>> CheckAsync(string userCode, string clientIdentifier)
    {
        var now = timeProvider.GetUtcNow();
        var deviceAuthOptions = options.Value.DeviceAuthorization.NotNull(nameof(OidcOptions.DeviceAuthorization));

        // Check per-user-code exponential backoff
        var userCodeKey = keyFactory.UserCodeRateLimitKey(userCode);
        var userCodeAttempts = await storage.GetAsync<RateLimitState>(userCodeKey, removeOnRetrieval: false);

        if (userCodeAttempts is { BlockedUntil: { } blockedUntilTimestamp })
        {
            var blockedUntil = blockedUntilTimestamp.ToDateTimeOffset();
            if (now < blockedUntil)
            {
                var retryAfter = blockedUntil - now;

                LogUserCodeRateLimited(_fingerprints.Of(userCode), blockedUntil, userCodeAttempts.FailureCount);

                return retryAfter;
            }
        }

        // Check per-IP rate limiting
        var ipKey = keyFactory.IpRateLimitKey(clientIdentifier);
        var ipAttempts = await storage.GetAsync<RateLimitState>(ipKey, removeOnRetrieval: false);

        if (ipAttempts != null && deviceAuthOptions.MaxIpFailuresPerMinute <= ipAttempts.FailureCount)
        {
            var firstFailure = ipAttempts.FirstFailureAt.ToDateTimeOffset();
            var retryAfter = deviceAuthOptions.RateLimitSlidingWindow - (now - firstFailure);
            if (retryAfter > TimeSpan.Zero)
            {
                LogIpRateLimited(clientIdentifier, ipAttempts.FailureCount);

                return retryAfter;
            }
        }

        return true;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Each count is read and written under a gate shared by the callers of one process, so the
    /// count is exact between them.
    /// </remarks>
    public async Task RecordFailureAsync(string userCode, string clientIdentifier)
    {
        var now = timeProvider.GetUtcNow();
        var deviceAuthOptions = options.Value.DeviceAuthorization.NotNull(nameof(OidcOptions.DeviceAuthorization));

        // One after the other, never nested: keys share the gate's locks, so holding two at once could deadlock
        var userCodeKey = keyFactory.UserCodeRateLimitKey(userCode);
        var userCodeState = await Gate.HoldAsync(
            userCodeKey, () => CountAgainstUserCodeAsync(userCodeKey, now, deviceAuthOptions));

        if (userCodeState.BlockedUntil is { } blockedUntil)
            LogUserCodeBlocked(_fingerprints.Of(userCode), blockedUntil.ToDateTimeOffset(), userCodeState.FailureCount);

        var ipState = await RecordAgainstAddressAsync(clientIdentifier, now, deviceAuthOptions);

        // Security event logging for monitoring
        if (deviceAuthOptions.MaxFailuresBeforeBackoff <= userCodeState.FailureCount ||
            deviceAuthOptions.MaxIpFailuresPerMinute <= ipState.FailureCount)
        {
            LogBruteForceDetected(
                _fingerprints.Of(userCode), clientIdentifier, userCodeState.FailureCount, ipState.FailureCount);
        }
    }

    /// <inheritdoc />
    public async Task RecordUnknownCodeAsync(string clientIdentifier)
    {
        var now = timeProvider.GetUtcNow();
        var deviceAuthOptions = options.Value.DeviceAuthorization.NotNull(nameof(OidcOptions.DeviceAuthorization));

        // No per-code count: there is no code. Charging this to the value that was typed would count the
        // one thing a guesser never repeats, and would let it spend the allowance of a code issued later.
        await RecordAgainstAddressAsync(clientIdentifier, now, deviceAuthOptions);
    }

    /// <summary>
    /// Counts one failure against the user code, with exponential backoff after the configured threshold.
    /// </summary>
    private async Task<RateLimitState> CountAgainstUserCodeAsync(
        string userCodeKey, DateTimeOffset now, DeviceAuthorizationOptions deviceAuthOptions)
    {
        var userCodeState = await storage.GetAsync<RateLimitState>(userCodeKey, removeOnRetrieval: false)
            ?? new RateLimitState { FirstFailureAt = Timestamp.FromDateTimeOffset(now) };

        userCodeState.FailureCount++;
        userCodeState.LastFailureAt = Timestamp.FromDateTimeOffset(now);

        if (userCodeState.FailureCount >= deviceAuthOptions.MaxFailuresBeforeBackoff)
        {
            var backoffSeconds = Math.Pow(2, userCodeState.FailureCount - deviceAuthOptions.MaxFailuresBeforeBackoff);
            var cappedBackoff = TimeSpan.FromSeconds(Math.Min(backoffSeconds, deviceAuthOptions.MaxBackoffDuration.TotalSeconds));
            userCodeState.BlockedUntil = Timestamp.FromDateTimeOffset(now.Add(cappedBackoff));
        }

        await storage.SetAsync(
            userCodeKey,
            userCodeState,
            new StorageOptions { AbsoluteExpirationRelativeToNow = deviceAuthOptions.CodeLifetime });

        return userCodeState;
    }

    private Task<RateLimitState> RecordAgainstAddressAsync(
        string clientIdentifier, DateTimeOffset now, DeviceAuthorizationOptions deviceAuthOptions)
    {
        var ipKey = keyFactory.IpRateLimitKey(clientIdentifier);
        return Gate.HoldAsync(ipKey, () => CountAgainstAddressAsync(ipKey, now, deviceAuthOptions));
    }

    /// <summary>
    /// Counts one failure against the address, starting a new sliding window when the last one is over.
    /// </summary>
    private async Task<RateLimitState> CountAgainstAddressAsync(
        string ipKey, DateTimeOffset now, DeviceAuthorizationOptions deviceAuthOptions)
    {
        var ipState = await storage.GetAsync<RateLimitState>(ipKey, removeOnRetrieval: false);

        if (ipState == null || ipState.FirstFailureAt.ToDateTimeOffset() + deviceAuthOptions.RateLimitSlidingWindow < now)
        {
            ipState = new RateLimitState { FirstFailureAt = now.ToTimestamp() };
        }

        ipState.FailureCount++;
        ipState.LastFailureAt = now.ToTimestamp();

        await storage.SetAsync(
            ipKey,
            ipState,
            new () { AbsoluteExpirationRelativeToNow = deviceAuthOptions.IpRateLimitStateExpiration });

        return ipState;
    }

    /// <inheritdoc />
    public async Task RecordSuccessAsync(string userCode, string clientIdentifier)
    {
        // Clear the per-user-code backoff: this code has now been verified, so its own attempt
        // history is no longer relevant. The per-IP counter is deliberately left intact - it caps
        // brute-force attempts spanning many distinct codes from one source (RFC 8628 Section 5.1),
        // and an occasional successful verification must not reset that cross-code budget.
        var userCodeKey = keyFactory.UserCodeRateLimitKey(userCode);
        await storage.RemoveAsync(userCodeKey);

        LogUserCodeVerified(_fingerprints.Of(userCode), clientIdentifier);
    }
}
