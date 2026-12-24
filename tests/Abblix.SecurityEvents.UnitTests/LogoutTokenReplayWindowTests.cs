// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using Abblix.Jwt.ReplayPrevention;
using Abblix.SecurityEvents.BackChannelLogout;
using Abblix.SecurityEvents.Validation;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

// The profile admits a token for the clock tolerance past "exp", so it stays reserved that long: otherwise a
// captured token replays, without end if the cache floors a non-positive lifetime to a few seconds.
public class LogoutTokenReplayWindowTests
{
    private const string Issuer = "https://op.example.com";
    private const string ClientId = "client_123";

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1754040000);

    private sealed class RecordingReplayCache : IReplayCache
    {
        public DateTimeOffset? ReservedUntil { get; private set; }

        public Task<bool> TryReserveAsync(
            string identifier, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            ReservedUntil = expiresAt;
            return Task.FromResult(true);
        }

        public Task ReleaseAsync(string identifier, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    // A profile that accepts whatever it is handed, so the case is about the guard alone.
    private sealed class AcceptingProfile(SecurityEventToken token) : ISecurityEventTokenValidator
    {
        public ValueTask<SecurityEventTokenValidationError?> ValidateAsync(
            SecurityEventTokenValidationContext context,
            CancellationToken cancellationToken)
        {
            context.Token = token;
            return ValueTask.FromResult<SecurityEventTokenValidationError?>(null);
        }
    }

    [Theory]
    [InlineData(1754040300L, 0)]
    [InlineData(253401955199L, 3)]
    public async Task TheReservationOutlastsTheExpiry_ByTheClockToleranceTheProfileAllows(
        long expiration, int toleranceDays)
    {
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiration);

        var token = new JsonWebToken();
        token.Payload.Issuer = Issuer;
        token.Payload.Audiences = [ClientId];
        token.Payload.JwtId = "jti-1";
        token.Payload.Subject = "user_456";
        token.Payload.IssuedAt = Now;
        token.Payload.ExpiresAt = expiresAt;

        var options = new BackChannelLogoutValidationOptions
        {
            ExpectedAudience = ClientId,
            ExpectedIssuers = [Issuer],
            IssuedAtTolerance = TimeSpan.FromDays(toleranceDays),
        };

        var cache = new RecordingReplayCache();
        var validator = new LogoutTokenValidator(
            new AcceptingProfile(new SecurityEventToken(token)), options, cache);

        await validator.ValidateAsync("a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(expiresAt + options.IssuedAtTolerance, cache.ReservedUntil);
    }

    // Verified without lifetime handling, so this validator is the first reader of "exp": a value no date can hold
    // is a validation failure, not an exception out of the intake.
    [Theory]
    [InlineData(99999999999999L, 0)]
    [InlineData(253402300799L, 1)]
    [InlineData(253401955200L, 3)]
    public async Task AnExpiryNoReservationCanOutlast_IsAValidationFailure(long expiration, int toleranceDays)
    {
        var token = new JsonWebToken();
        token.Payload.Issuer = Issuer;
        token.Payload.Audiences = [ClientId];
        token.Payload.JwtId = "jti-1";
        token.Payload.Subject = "user_456";
        token.Payload.IssuedAt = Now;
        token.Payload.Json[JwtClaimTypes.ExpiresAt] = expiration;

        var validator = new LogoutTokenValidator(
            new AcceptingProfile(new SecurityEventToken(token)),
            new BackChannelLogoutValidationOptions
            {
                ExpectedAudience = ClientId,
                ExpectedIssuers = [Issuer],
                IssuedAtTolerance = TimeSpan.FromDays(toleranceDays),
            },
            new RecordingReplayCache());

        var failure = await Assert.ThrowsAsync<LogoutTokenValidationException>(
            () => validator.ValidateAsync("a.b.c", TestContext.Current.CancellationToken));

        Assert.Contains(JwtClaimTypes.ExpiresAt, failure.Message, StringComparison.Ordinal);
    }

    // The window step has already refused the token by name, so a handler reading a timestamp accessor afterwards
    // must get null, not an exception.
    [Theory]
    [InlineData(JwtClaimTypes.IssuedAt)]
    [InlineData("toe")]
    public void AnUnreadableTimestamp_ReadsAsAbsentFromTheReceiversAccessors(string claim)
    {
        var token = new JsonWebToken();
        token.Payload.Json[claim] = 99999999999999L;

        var set = new SecurityEventToken(token);

        Assert.Null(claim == "toe" ? set.TimeOfEvent : set.IssuedAt);
    }
}
