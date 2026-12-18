// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using Abblix.Utils;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// FAPI 2.0 Security Profile section 5.3.2.1: accept iat/nbf up to 10 s ahead and reject over 60 s ahead.
// Two requirements, each with its own cases: a check refusing everything meets the second only.
public class ClockOffsetTests
{
    private static readonly DateTimeOffset Now =
        new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

    private static IServiceProvider CreateServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    private static string EncodeBase64Url(string input)
        => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(input));

    // Carries only the timestamps a case is about, so a case about iat cannot pass or fail on nbf.
    private static Task<Result<JsonWebToken, JwtValidationError>> Validate(
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? expiresAt = null,
        TimeSpan? skew = null,
        TimeSpan? ceiling = null)
    {
        var claims = new Dictionary<string, object>();
        if (issuedAt.HasValue) claims["iat"] = issuedAt.Value.ToUnixTimeSeconds();
        if (notBefore.HasValue) claims["nbf"] = notBefore.Value.ToUnixTimeSeconds();
        if (expiresAt.HasValue) claims["exp"] = expiresAt.Value.ToUnixTimeSeconds();

        var jwt = EncodeBase64Url("""{"alg":"none"}""")
                  + "." + EncodeBase64Url(JsonSerializer.Serialize(claims)) + ".";

        var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveIssuerSigningKeys = _ => AsyncEnumerable.Empty<JsonWebKey>(),
            ResolveTokenDecryptionKeys = _ => AsyncEnumerable.Empty<JsonWebKey>(),
            // Lifetime alone: the tokens here carry no iss, aud or signature, and requiring any of
            // those would refuse them for a reason that is not what these cases are about.
            Options = ValidationOptions.ValidateLifetime,
        };

        // Set only when given, so a case about the default is not satisfied by a value supplied here.
        if (skew.HasValue)
            parameters.ClockSkew = skew.Value;

        if (ceiling.HasValue)
            parameters.ClockSkew = parameters.ClockSkew.BoundedBy(ceiling);

        return validator.ValidateAsync(jwt, parameters);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(10)]
    public async Task IssuedAtWithinTheTolerance_IsAccepted(int secondsAhead)
    {
        var result = await Validate(
            issuedAt: Now.AddSeconds(secondsAhead),
            skew: TimeSpan.FromSeconds(10));

        Assert.True(result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(30)]
    public async Task NotBeforeWithinTheTolerance_IsAccepted(int secondsAhead)
    {
        // A value the default does not supply, so the row measures the skew the caller asked for
        // rather than the one every other case would have got anyway.
        var result = await Validate(
            notBefore: Now.AddSeconds(secondsAhead),
            expiresAt: Now.AddHours(1),
            skew: TimeSpan.FromSeconds(30));

        Assert.True(result.TryGetSuccess(out _));
    }

    // The window here is the skew this case asks for, not a profile's ceiling.
    [Theory]
    [InlineData(11)]
    [InlineData(90)]
    public async Task IssuedAtBeyondTheTolerance_IsRefused(int secondsAhead)
    {
        var result = await Validate(
            issuedAt: Now.AddSeconds(secondsAhead),
            skew: TimeSpan.FromSeconds(10));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("future", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(31)]
    [InlineData(90)]
    public async Task NotBeforeBeyondTheTolerance_IsRefused(int secondsAhead)
    {
        var result = await Validate(
            notBefore: Now.AddSeconds(secondsAhead),
            expiresAt: Now.AddHours(1),
            skew: TimeSpan.FromSeconds(30));

        Assert.True(result.TryGetFailure(out _));
    }

    // A client assertion may carry iat with neither nbf nor exp, so iat must be checked on its own.
    [Fact]
    public async Task IssuedAtAloneIsStillChecked()
    {
        var result = await Validate(issuedAt: Now.AddMinutes(10));

        Assert.True(result.TryGetFailure(out _));
    }

    // Token age is bounded by exp or the caller's maximum age; refusing an old iat breaks long-lived tokens.
    [Fact]
    public async Task IssuedAtInThePast_IsAccepted()
    {
        var result = await Validate(issuedAt: Now.AddYears(-1));

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WithoutTolerance_TheInstantItselfIsAccepted()
    {
        Assert.True((await Validate(issuedAt: Now, skew: TimeSpan.Zero)).TryGetSuccess(out _));
        Assert.True((await Validate(issuedAt: Now.AddSeconds(1), skew: TimeSpan.Zero))
            .TryGetFailure(out _));
    }

    // Both ahead at once pins the order of the checks: a post-dated token is answered "not yet valid".
    [Fact]
    public async Task NotBeforeAndIssuedAtBothAhead_AnswersAboutNotBefore()
    {
        var result = await Validate(
            issuedAt: Now.AddMinutes(10),
            notBefore: Now.AddMinutes(10),
            expiresAt: Now.AddHours(1));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("not yet valid", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // The default skew is none: one granted unasked would widen expiry for every caller with a deadline,
    // so a profile that requires a skew supplies it.
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    [InlineData(300, false)]
    public async Task TheDefaultTolerance_IsNone(int secondsAhead, bool accepted)
    {
        var result = await Validate(issuedAt: Now.AddSeconds(secondsAhead));

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    // FAPI 2.0 section 5.3.2.1 note 3: the limit stops iat and nbf checks being switched off,
    // so a ceiling must hold against a caller asking for a larger skew.
    [Theory]
    [InlineData(60, true)]
    [InlineData(61, false)]
    [InlineData(240, false)]
    public async Task UnderACeiling_AheadOfItIsRefusedWhateverSkewIsAsked(int secondsAhead, bool accepted)
    {
        var result = await Validate(
            issuedAt: Now.AddSeconds(secondsAhead),
            skew: TimeSpan.FromMinutes(5),
            ceiling: TimeSpan.FromSeconds(60));

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    // The control for the ceiling cases: RFC 7523 section 3 allows clock skew and names no bound.
    [Theory]
    [InlineData(61)]
    [InlineData(240)]
    public async Task WithNoCeiling_TheWholeSkewIsAllowedAhead(int secondsAhead)
    {
        var result = await Validate(
            issuedAt: Now.AddSeconds(secondsAhead),
            skew: TimeSpan.FromMinutes(5));

        Assert.True(result.TryGetSuccess(out _));
    }

    // The ceiling bounds lateness past exp too: a clock distrusted one way is not trusted the other.
    [Theory]
    [InlineData(-59, true)]
    [InlineData(-61, false)]
    [InlineData(-240, false)]
    public async Task UnderACeiling_PastExpiryIsBoundedToo(int secondsPastExpiry, bool accepted)
    {
        var result = await Validate(
            expiresAt: Now.AddSeconds(secondsPastExpiry),
            skew: TimeSpan.FromMinutes(5),
            ceiling: TimeSpan.FromSeconds(60));

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    // The control for the expiry ceiling: no specification here bounds how long past exp a caller may allow.
    [Fact]
    public async Task PastExpiry_TheWholeSkewApplies()
    {
        var result = await Validate(
            expiresAt: Now.AddMinutes(-4),
            skew: TimeSpan.FromMinutes(5));

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task PastExpiry_BeyondTheSkew_IsRefused()
    {
        var result = await Validate(
            expiresAt: Now.AddMinutes(-6),
            skew: TimeSpan.FromMinutes(5));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("expired", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // Expiry is compared with <=, so a token at exp is already expired, unlike the forward limit.
    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, false)]
    [InlineData(300, false)]
    public async Task TheDefaultTolerance_GrantsNothingPastExpiryEither(int secondsPast, bool accepted)
    {
        var result = await Validate(expiresAt: Now.AddSeconds(-secondsPast));

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }
}
