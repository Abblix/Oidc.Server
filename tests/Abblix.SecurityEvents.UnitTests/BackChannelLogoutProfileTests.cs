// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Validation;
using Abblix.SecurityEvents.BackChannelLogout;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

// Driven through AddBackChannelLogoutReceiver on purpose: a profile composed here would say nothing about whether
// the shipped registration reshapes the security-event default that way.
public class BackChannelLogoutProfileTests
{
    private const string Issuer = "https://op.example.com";
    private const string ClientId = "client_123";

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1754040000);

    // Accepts everything and returns the token's own claims: what is under test is composition, not cryptography.
    private sealed class AcceptingVerifier : ISecurityEventTokenVerifier
    {
        public Task<Result<JsonWebToken, SecurityEventTokenValidationError>> VerifyAsync(
            string compactToken,
            TokenTypePolicy tokenTypes,
            string? keyId = null,
            CancellationToken cancellationToken = default)
        {
            var segments = compactToken.Split('.');
            var token = new JsonWebToken
            {
                Header = new JsonWebTokenHeader(DecodeSegment(segments[0])),
                Payload = new JsonWebTokenPayload(DecodeSegment(segments[1])),
            };

            return Task.FromResult((Result<JsonWebToken, SecurityEventTokenValidationError>)(token));
        }

        private static JsonObject DecodeSegment(string segment)
            => (JsonObject)JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(segment)))!;
    }

    private static ISecurityEventTokenValidator LogoutProfileValidator()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.AddSingleton<ISecurityEventTokenVerifier>(new AcceptingVerifier());
        services.AddSecurityEvents();

        services.AddBackChannelLogoutReceiver(new BackChannelLogoutValidationOptions
        {
            ExpectedAudience = ClientId,
            ExpectedIssuers = [Issuer],
        });

        return services.BuildServiceProvider()
            .GetRequiredKeyedService<ISecurityEventTokenValidator>(
                ValidationProfileKeys.LogoutToken);
    }

    private static SecurityEventTokenValidationOptions ReceiverOptions() => new()
    {
        ExpectedAudience = ClientId,
        ExpectedIssuers = [Issuer],
    };

    private static string LogoutCompact(Action<JsonWebToken>? mutate = null)
    {
        var built = new SecurityEventTokenBuilder(new FakeTimeProvider(Now))
            .WithIssuer(Issuer)
            .WithAudience(ClientId)
            .WithJwtId("jti-1")
            .WithSubject("user_456")
            .WithClaim(IanaClaimTypes.Sid, "session_789")
            .WithEvent(LogoutTokenClaims.BackChannelLogoutEvent)
            .Build();

        // The logout shape the provider emits: its own type and a required lifetime, written
        // through the open model exactly as the producing side writes them.
        built.Token.Header.Type = JsonWebTokenTypes.LogoutToken;
        built.Token.Payload.ExpiresAt = Now + TimeSpan.FromMinutes(5);

        mutate?.Invoke(built.Token);

        var header = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(built.Token.Header.Json.ToJsonString()));
        var payload = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(built.Token.Payload.Json.ToJsonString()));
        return $"{header}.{payload}.signature";
    }

    [Fact]
    public async Task ALogoutToken_PassesTheLogoutProfile()
    {
        var result = await LogoutProfileValidator().ValidateAsync(
            LogoutCompact(), ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validated), "Validation unexpectedly failed.");
        Assert.Equal("user_456", validated.Token.Subject);
    }

    // Back-Channel Logout 1.0 Section 4.1: "requiring explicitly typed Logout Tokens will break most existing
    // deployments", so the type rule must refuse other kinds rather than require this one.
    [Fact]
    public async Task AnUntypedLogoutToken_PassesTheLogoutProfile()
    {
        var compact = LogoutCompact(token => token.Header.Json.Remove(JwtClaimTypes.Type));

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out _), "An untyped Logout Token was refused.");
    }

    [Fact]
    public async Task AGenericSecurityEventToken_IsRefused_ByTheLogoutProfile()
    {
        // Mutual exclusion cuts both ways: the profile that relaxed the default "typ" check did
        // not stop typing - it refuses a type belonging to another kind.
        var compact = LogoutCompact(token => token.Header.Type = SecurityEventToken.TokenType);

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.TokenConfusion, error.Code);
    }

    [Fact]
    public async Task AMissingExpiration_IsRefused()
    {
        var compact = LogoutCompact(token => token.Payload.Json.Remove(JwtClaimTypes.ExpiresAt));

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.Custom, error.Code);
    }

    [Theory]
    [InlineData("\"abc\"")]
    [InlineData("{}")]
    [InlineData("1e300")]
    public async Task AnUnreadableExpiration_IsMalformed(string expiration)
    {
        var compact = LogoutCompact(token => token.Payload.Json[JwtClaimTypes.ExpiresAt] = JsonNode.Parse(expiration));

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.MalformedToken, error.Code);
    }

    // Section 2.6 step 4 validates "exp" as in an ID Token: a presence check alone would leave a captured token
    // usable for as long as anyone kept it.
    [Fact]
    public async Task AnExpiredLogoutToken_IsRefused()
    {
        var compact = LogoutCompact(token => token.Payload.ExpiresAt = Now - TimeSpan.FromHours(1));

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.Custom, error.Code);
    }

    [Fact]
    public async Task ANonce_IsRefused()
    {
        var compact = LogoutCompact(token => token.Payload[IanaClaimTypes.Nonce] = "n-0S6_WzA2Mj");

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.TokenConfusion, error.Code);
    }

    [Fact]
    public async Task NeitherSubNorSid_IsRefused()
    {
        var compact = LogoutCompact(token =>
        {
            token.Payload.Json.Remove(JwtClaimTypes.Subject);
            token.Payload.Json.Remove(IanaClaimTypes.Sid);
        });

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.Custom, error.Code);
    }

    [Fact]
    public async Task ADifferentEventType_IsRefused()
    {
        var compact = LogoutCompact(token =>
        {
            token.Payload.Json[IanaClaimTypes.Events] = new JsonObject
            {
                ["https://example.com/events/something-else"] = new JsonObject(),
            };
        });

        var result = await LogoutProfileValidator().ValidateAsync(
            compact, ReceiverOptions(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(SecurityEventTokenErrorCode.Custom, error.Code);
    }
    // The algorithm policy lives in the real verifier, hence a real key and signature. RS256, the default under
    // Back-Channel Logout 1.0 Section 2.6, must pass unconfigured.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, true)]
    [InlineData(SigningAlgorithms.ES256, false)]
    public async Task TheAlgorithmPolicy_ReachesALogoutToken(string algorithm, bool acceptedByDefault)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        JsonWebKey key = algorithm == SigningAlgorithms.ES256
            ? JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256)
            : JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, algorithm);

        var compact = await SignedLogoutTokenAsync(key, algorithm, cancellationToken);

        var result = await RealVerifierProfile(key).ValidateAsync(
            compact, ReceiverOptions(), cancellationToken);

        Assert.Equal(acceptedByDefault, result.TryGetSuccess(out _));

        if (acceptedByDefault)
            return;

        // The refusal has to be actionable: the message names the algorithm the provider signed with
        // and the one this receiver would have taken, which is the whole of what the host must change.
        Assert.True(result.TryGetFailure(out var error));

        Assert.Equal(SecurityEventTokenErrorCode.SignatureInvalid, error.Code);
        Assert.Contains(algorithm, error.Description, StringComparison.Ordinal);
        Assert.Contains(SigningAlgorithms.RS256, error.Description, StringComparison.Ordinal);

        var widened = await RealVerifierProfile(key, [algorithm]).ValidateAsync(
            compact, ReceiverOptions(), cancellationToken);

        Assert.True(widened.TryGetSuccess(out _), $"{algorithm} was refused after widening.");
    }

    private static async Task<string> SignedLogoutTokenAsync(
        JsonWebKey key, string algorithm, CancellationToken cancellationToken)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.AddSecurityEvents(options =>
        {
            options.SigningKeySource = _ => Task.FromResult(key);
            options.AllowedSigningAlgorithms = [algorithm];
        });

        await using var transmitter = services.BuildServiceProvider();

        var built = new SecurityEventTokenBuilder(new FakeTimeProvider(Now))
            .WithIssuer(Issuer)
            .WithAudience(ClientId)
            .WithJwtId("jti-1")
            .WithSubject("user_456")
            .WithClaim(IanaClaimTypes.Sid, "session_789")
            .WithEvent(LogoutTokenClaims.BackChannelLogoutEvent)
            .Build();

        built.Token.Header.Type = JsonWebTokenTypes.LogoutToken;
        built.Token.Payload.ExpiresAt = Now + TimeSpan.FromMinutes(5);

        return await transmitter.GetRequiredService<ISecurityEventTokenSigner>()
            .SignAsync(built, cancellationToken);
    }

    private static ISecurityEventTokenValidator RealVerifierProfile(
        JsonWebKey key, string[]? allowedAlgorithms = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.AddSingleton<IIssuerKeyResolver>(new SingleKeyResolver(key));
        services.AddSecurityEvents(options => options.AllowedSigningAlgorithms = allowedAlgorithms);

        services.AddBackChannelLogoutReceiver(new BackChannelLogoutValidationOptions
        {
            ExpectedAudience = ClientId,
            ExpectedIssuers = [Issuer],
        });

        return services.BuildServiceProvider()
            .GetRequiredKeyedService<ISecurityEventTokenValidator>(ValidationProfileKeys.LogoutToken);
    }

    private sealed class SingleKeyResolver(JsonWebKey key) : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer,
            string? keyId = null,
            [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            yield return key;
        }
    }
}
