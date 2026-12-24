// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using Abblix.Jwt.ReplayPrevention;
using Abblix.SecurityEvents.Delivery;
using Abblix.SecurityEvents.Validation;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

public class PushDeliveryHandlerTests
{
    private const string SetMediaType = "application/secevent+jwt";

    private static SecurityEventToken BuildToken(string jwtId = "set-1")
        => new SecurityEventTokenBuilder()
            .WithIssuer("https://tr.example.com")
            .WithJwtId(jwtId)
            .WithEvent("https://example.com/events/test")
            .Build();

    private sealed class StubValidator(SecurityEventTokenValidationError? error, SecurityEventToken? token)
        : ISecurityEventTokenValidator
    {
        public int Calls { get; private set; }

        public string? CompactToken { get; private set; }

        public ValueTask<SecurityEventTokenValidationError?> ValidateAsync(
            SecurityEventTokenValidationContext context,
            CancellationToken cancellationToken)
        {
            Calls++;
            CompactToken = context.CompactToken;
            context.Token = token;
            return ValueTask.FromResult(error);
        }
    }

    private sealed class RecordingSink(DeliveryError? refusal = null) : ISecurityEventSink
    {
        public List<ValidatedSecurityEventToken> Consumed { get; } = [];

        public Task<DeliveryError?> ConsumeAsync(
            ValidatedSecurityEventToken token,
            CancellationToken cancellationToken = default)
        {
            Consumed.Add(token);
            return Task.FromResult(refusal);
        }
    }

    private sealed class FakeReplayCache : IReplayCache
    {
        private readonly HashSet<string> _seen = [];

        public Task<bool> TryReserveAsync(
            string identifier,
            DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default)
            => Task.FromResult(_seen.Add(identifier));

        public Task ReleaseAsync(string identifier, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    [Fact]
    public async Task WrongContentType_IsRejected_BeforeAnyValidation()
    {
        var validator = new StubValidator(error: null, token: BuildToken());
        var sink = new RecordingSink();
        var handler = new PushDeliveryHandler(validator, new SecurityEventTokenValidationOptions(), sink);

        var result = await handler.HandleAsync(
            "application/json", "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(DeliveryErrorCodes.InvalidRequest, result.Error!.Error);
        Assert.Equal(0, validator.Calls);
        Assert.Empty(sink.Consumed);
    }

    [Fact]
    public async Task ContentTypeParameters_DoNotFailAConformantTransmitter()
    {
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: BuildToken()),
            new SecurityEventTokenValidationOptions(),
            new RecordingSink());

        var result = await handler.HandleAsync(
            $"{SetMediaType}; charset=utf-8", "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Accepted, result.StatusCode);
        Assert.Null(result.Error);
    }

    [Fact]
    public async Task EmptyBody_IsRejected()
    {
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: BuildToken()),
            new SecurityEventTokenValidationOptions(),
            new RecordingSink());

        var result = await handler.HandleAsync(SetMediaType, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(DeliveryErrorCodes.InvalidRequest, result.Error!.Error);
    }

    [Fact]
    public async Task ValidationError_TravelsInRegistryVocabulary()
    {
        // The transmitter reads the coarse registry code; the pipeline's own sentence rides
        // beside it, so the operator on the other side loses nothing.
        var validator = new StubValidator(
            new SecurityEventTokenValidationError(
                SecurityEventTokenErrorCode.AudienceMismatch, "not for this receiver"),
            token: null);
        var sink = new RecordingSink();
        var handler = new PushDeliveryHandler(validator, new SecurityEventTokenValidationOptions(), sink);

        var result = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(DeliveryErrorCodes.InvalidAudience, result.Error!.Error);
        Assert.Equal("not for this receiver", result.Error.Description);
        Assert.Empty(sink.Consumed);
    }

    [Fact]
    public async Task ValidToken_ReachesTheSink_AndEarnsTheEmptyAccepted()
    {
        var token = BuildToken();
        var sink = new RecordingSink();
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: token), new SecurityEventTokenValidationOptions(), sink);

        var result = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(PushDeliveryResult.Accepted, result);
        Assert.Same(token, Assert.Single(sink.Consumed).Token);
    }

    // A line break a transmitter ends the body with is not part of the SET.
    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public async Task ABodyEndingInALineBreak_IsValidatedWithoutIt(string ending)
    {
        var validator = new StubValidator(error: null, token: BuildToken());
        var handler = new PushDeliveryHandler(validator, new SecurityEventTokenValidationOptions(), new RecordingSink());

        var result = await handler.HandleAsync(
            SetMediaType, "a.b.c" + ending, TestContext.Current.CancellationToken);

        Assert.Equal(PushDeliveryResult.Accepted, result);
        Assert.Equal("a.b.c", validator.CompactToken);
    }

    [Fact]
    public async Task SinkRefusal_TravelsInThe400()
    {
        // The framework's own case: a verification event whose "state" is not what this
        // receiver sent (SSF 1.0 Section 8.1.4.1) - a verdict only the consumer can reach.
        var refusal = new DeliveryError(DeliveryErrorCodes.InvalidState, "state mismatch");
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: BuildToken()),
            new SecurityEventTokenValidationOptions(),
            new RecordingSink(refusal));

        var result = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Same(refusal, result.Error);
    }

    [Fact]
    public async Task UntrackableEnvelope_WithReplayCache_FailsClosed()
    {
        // The default profile requires "jti" (RFC 8417 Section 2.2), so only a weakened one yields this token, and
        // a token that replay accounting cannot track must be rejected rather than consumed.
        var jtiless = new SecurityEventToken(new Abblix.Jwt.JsonWebToken
        {
            Payload = { Issuer = "https://tr.example.com" },
        });
        var sink = new RecordingSink();
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: jtiless),
            new SecurityEventTokenValidationOptions(),
            sink,
            new FakeReplayCache());

        var result = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(DeliveryErrorCodes.InvalidRequest, result.Error!.Error);
        Assert.Empty(sink.Consumed);
    }

    // The profile is the host's own, without the freshness step; the bound is a day before the last instant.
    [Theory]
    [InlineData(253402300799L, 1, false)]
    [InlineData(253401955199L, 3, true)]
    [InlineData(253401955200L, 3, false)]
    public async Task AnIssueTimeNoReservationCanOutlast_IsRefused_BeforeTheSink(
        long issuedAt, int retentionDays, bool accepted)
    {
        var token = BuildToken();
        token.Token.Payload.Json[Abblix.Jwt.JwtClaimTypes.IssuedAt] = issuedAt;
        var sink = new RecordingSink();
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: token),
            new SecurityEventTokenValidationOptions { ReplayRetention = TimeSpan.FromDays(retentionDays) },
            sink,
            new FakeReplayCache());

        var result = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(accepted ? HttpStatusCode.Accepted : HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(accepted ? null : DeliveryErrorCodes.InvalidRequest, result.Error?.Error);
        Assert.Equal(accepted ? 1 : 0, sink.Consumed.Count);
    }

    // RFC 8935 Section 2 lets a transmitter redeliver regardless of earlier responses, and the sink's own contract
    // requires it to be idempotent.
    [Fact]
    public async Task Redelivery_IsAcknowledged()
    {
        var sink = new RecordingSink();
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: BuildToken()),
            new SecurityEventTokenValidationOptions(),
            sink,
            new FakeReplayCache());

        var first = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);
        var second = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Accepted, first.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, second.StatusCode);
        Assert.Equal(2, sink.Consumed.Count);
    }

    // Reserving before the sink would lose a refused event while reporting success: the retry would be answered 202
    // without the sink ever seeing it.
    [Fact]
    public async Task ADeliveryTheSinkRefused_IsConsumedAgain_WhenTheTransmitterRetries()
    {
        var sink = new RecordingSink(new DeliveryError(DeliveryErrorCodes.InvalidState, "not yet"));
        var handler = new PushDeliveryHandler(
            new StubValidator(error: null, token: BuildToken()),
            new SecurityEventTokenValidationOptions(),
            sink,
            new FakeReplayCache());

        var first = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);
        var retry = await handler.HandleAsync(
            SetMediaType, "a.b.c", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, first.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, retry.StatusCode);
        Assert.Equal(2, sink.Consumed.Count);
    }
}
