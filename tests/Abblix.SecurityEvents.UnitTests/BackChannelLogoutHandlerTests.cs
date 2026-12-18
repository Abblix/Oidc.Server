// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Mime;
using Abblix.Jwt.ReplayPrevention;
using Abblix.SecurityEvents.BackChannelLogout;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

public class BackChannelLogoutHandlerTests
{
    private const string Issuer = "https://op.example.com";
    private const string Token = "header.payload.signature";

    // Reports the token it was asked about, so a case can say which string reached validation.
    private sealed class StubValidator(string? refuseWith = null, string? tokenId = "jti-1") : ILogoutTokenValidator
    {
        public string? Received { get; private set; }

        public Task<LogoutNotification> ValidateAsync(
            string logoutToken, CancellationToken cancellationToken = default)
        {
            Received = logoutToken;

            return refuseWith is null
                ? Task.FromResult(new LogoutNotification(Issuer, "user-1", "session-1", tokenId))
                : throw new LogoutTokenValidationException(refuseWith);
        }
    }

    private sealed class RecordingSink(string? refuseWith = null) : ILogoutNotificationSink
    {
        public List<LogoutNotification> Consumed { get; } = [];

        public Task<string?> ConsumeAsync(
            LogoutNotification notification, CancellationToken cancellationToken = default)
        {
            Consumed.Add(notification);
            return Task.FromResult(refuseWith);
        }
    }

    private sealed class ReleasingCache(Exception? releaseFails = null) : IReplayCache
    {
        public List<string> Released { get; } = [];

        public List<CancellationToken> ReleasedWith { get; } = [];

        public Task<bool> TryReserveAsync(
            string identifier, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task ReleaseAsync(string identifier, CancellationToken cancellationToken = default)
        {
            Released.Add(identifier);
            ReleasedWith.Add(cancellationToken);
            return releaseFails is null ? Task.CompletedTask : Task.FromException(releaseFails);
        }
    }

    private sealed class ThrowingSink(Exception failure) : ILogoutNotificationSink
    {
        public Task<string?> ConsumeAsync(
            LogoutNotification notification, CancellationToken cancellationToken = default)
            => Task.FromException<string?>(failure);
    }

    private static BackChannelLogoutHandler Handler(
        StubValidator validator, ILogoutNotificationSink sink)
        => new(NullLogger<BackChannelLogoutHandler>.Instance, validator, sink, new ReleasingCache());

    // Every line, not only the warnings: asserting "no warning" alone cannot tell silence from chatter at
    // Information.
    private sealed class RecordingLogger : ILogger<BackChannelLogoutHandler>
    {
        public List<(LogLevel Level, EventId EventId, string Message)> Lines { get; } = [];

        public IReadOnlyList<(EventId EventId, string Message)> Warnings =>
            [.. Lines.Where(line => line.Level == LogLevel.Warning).Select(line => (line.EventId, line.Message))];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Lines.Add((logLevel, eventId, formatter(state, exception)));
        }
    }

    [Fact]
    public async Task AWellFormedRequest_IsAccepted_AndReachesTheSink()
    {
        var validator = new StubValidator();
        var sink = new RecordingSink();

        var result = await Handler(validator, sink).HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            $"logout_token={Token}",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Null(result.Error);
        Assert.Equal(Token, validator.Received);
        Assert.Equal(Issuer, Assert.Single(sink.Consumed).Issuer);
    }

    // Section 2.5: "The POST body MAY contain other values in addition to logout_token. Values that are not
    // understood by the implementation MUST be ignored."
    [Fact]
    public async Task ParametersItDoesNotUnderstand_AreIgnored()
    {
        var validator = new StubValidator();
        var sink = new RecordingSink();

        var result = await Handler(validator, sink).HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            $"state=abc&logout_token={Token}&something_new=1",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Equal(Token, validator.Received);
    }

    // The content type is a media type, so a charset parameter beside it is still the encoding Section 2.5
    // requires - refusing over it would fail a conformant provider.
    [Fact]
    public async Task AContentTypeCarryingACharset_IsStillAccepted()
    {
        var validator = new StubValidator();

        var result = await Handler(validator, new RecordingSink()).HandleAsync(
            $"{MediaTypeNames.Application.FormUrlEncoded}; charset=UTF-8",
            $"logout_token={Token}",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
    }

    [Theory]
    [InlineData("application/json")]
    [InlineData(null)]
    public async Task AnotherContentType_IsRefused(string? contentType)
    {
        var validator = new StubValidator();
        var sink = new RecordingSink();

        var result = await Handler(validator, sink).HandleAsync(
            contentType, $"logout_token={Token}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(BackChannelLogoutError.InvalidRequest, result.Error!.Error);

        // Nothing downstream ran: a body this endpoint cannot read is not a token to validate.
        Assert.Null(validator.Received);
        Assert.Empty(sink.Consumed);
    }

    // Back-Channel Logout 1.0 Section 2.8 refers to RFC 6749 section 5.2, which limits error_description to
    // %x20-21 / %x23-5B / %x5D-7E.
    [Fact]
    public async Task ARefusalQuotingTheRequest_CarriesOnlyTheCharactersAllowed()
    {
        var result = await Handler(new StubValidator(), new RecordingSink()).HandleAsync(
            "text/plain; a=\"x\\y\"", $"logout_token={Token}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.All(result.Error!.Description, character => Assert.True(
            character is (>= '\x20' and <= '\x21') or (>= '\x23' and <= '\x5B') or (>= '\x5D' and <= '\x7E'),
            $"U+{(int)character:X4} in '{result.Error.Description}'"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("state=abc")]
    [InlineData("logout_token=")]
    public async Task AMissingToken_IsRefused(string body)
    {
        var validator = new StubValidator();

        var result = await Handler(validator, new RecordingSink()).HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded, body, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Null(validator.Received);
    }

    // Section 2.6: "If any of the validation steps fails, reject the Logout Token and return an HTTP 400 Bad
    // Request error."
    [Fact]
    public async Task ARefusedToken_AnswersBadRequest_CarryingTheReason()
    {
        var validator = new StubValidator("The Logout Token carries a nonce, which a Logout Token must not.");
        var sink = new RecordingSink();

        var result = await Handler(validator, sink).HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            $"logout_token={Token}",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Contains("nonce", result.Error!.Description);
        Assert.Empty(sink.Consumed);
    }

    // Section 2.8 answers 400 "if the logout request was invalid or the logout failed", so a sink that could not
    // end the sessions is answered as a failure.
    [Fact]
    public async Task ASinkThatCouldNotEndTheSessions_AnswersBadRequest()
    {
        var result = await Handler(new StubValidator(), new RecordingSink("The session store is unreachable."))
            .HandleAsync(
                MediaTypeNames.Application.FormUrlEncoded,
                $"logout_token={Token}",
                TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Contains("unreachable", result.Error!.Description);
    }

    // Each refusal path reaches the log through its own branch. The log is the operator's only way in: untrusted
    // keys and a wrong key document look identical from the 400s alone.
    [Theory]
    [InlineData("application/json", "logout_token=x", "Section 2.5 requires")]
    [InlineData(MediaTypeNames.Application.FormUrlEncoded, "other=x", "carries no 'logout_token'")]
    [InlineData(MediaTypeNames.Application.FormUrlEncoded, "logout_token=" + Token, "refused by the validator")]
    [InlineData(MediaTypeNames.Application.FormUrlEncoded, "logout_token=" + Token, "refused by the sink")]
    public async Task EveryRefusal_IsRecorded(string contentType, string body, string expected)
    {
        var logger = new RecordingLogger();
        var validator = expected.Contains("validator", StringComparison.Ordinal)
            ? new StubValidator("refused by the validator")
            : new StubValidator();
        var sink = new RecordingSink(
            expected.Contains("sink", StringComparison.Ordinal) ? "refused by the sink" : null);

        var handler = new BackChannelLogoutHandler(logger, validator, sink, new ReleasingCache());
        var result = await handler.HandleAsync(contentType, body, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);

        var (eventId, warning) = Assert.Single(logger.Warnings);
        Assert.Contains(Sanitized.Value(expected).ToString(), warning, StringComparison.Ordinal);
        Assert.Contains(result.Error!.Error, warning, StringComparison.Ordinal);

        // The number is the contract a runbook keys off, so it is asserted rather than the message:
        // the text may be reworded, the identifier may not move.
        Assert.Equal(LogEvents.BackChannelLogout.RequestRefused, eventId.Id);
    }

    // The endpoint is unauthenticated and this refusal quotes Content-Type, so an anonymous caller chooses what
    // the record says: it is written cut short and without its line breaks.
    [Fact]
    public async Task ARefusalQuotingTheCaller_IsRecordedCutShortAndOnOneLine()
    {
        var logger = new RecordingLogger();
        var handler = new BackChannelLogoutHandler(logger, new StubValidator(), new RecordingSink(null), new ReleasingCache());
        var contentType = "text/plain\r\nforged record " + new string('x', LongerThanAnyRecordKeeps);

        var result = await handler.HandleAsync(contentType, "logout_token=x", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        var (_, warning) = Assert.Single(logger.Warnings);
        Assert.DoesNotContain('\n', warning);
        Assert.DoesNotContain('\r', warning);
        Assert.True(warning.Length < contentType.Length);
    }

    // Longer than the part of a value the log keeps, so the record shows it was cut.
    private const int LongerThanAnyRecordKeeps = 5000;

    // Success is silent at EVERY level, so the refusals stay findable among ordinary traffic.
    [Fact]
    public async Task AnAcceptedRequest_RecordsNoWarning()
    {
        var logger = new RecordingLogger();
        var handler = new BackChannelLogoutHandler(
            logger, new StubValidator(), new RecordingSink(), new ReleasingCache());

        var result = await handler.HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            "logout_token=" + Token,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Empty(logger.Lines);
    }

    [Fact]
    public async Task AReleaseThatFails_LeavesTheSinksRefusalStanding_AndIsRecorded()
    {
        var logger = new RecordingLogger();
        var cache = new ReleasingCache(new InvalidOperationException("The cache did not answer."));
        var handler = new BackChannelLogoutHandler(
            logger, new StubValidator(), new RecordingSink("The session store is unreachable."), cache);

        var result = await handler.HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            "logout_token=" + Token,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Contains("unreachable", result.Error!.Description);
        Assert.Single(cache.Released);
        Assert.Contains(
            logger.Warnings,
            warning => warning.EventId.Id == LogEvents.BackChannelLogout.ReservationKept);
    }

    // The sink's failure, not the release's, is the one that explains the open session.
    [Fact]
    public async Task AReleaseThatFails_LeavesTheSinksExceptionStanding()
    {
        var sinkFailure = new InvalidOperationException("The session store did not answer.");
        var handler = new BackChannelLogoutHandler(
            new RecordingLogger(),
            new StubValidator(),
            new ThrowingSink(sinkFailure),
            new ReleasingCache(new InvalidOperationException("The cache did not answer.")));

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => handler.HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            "logout_token=" + Token,
            TestContext.Current.CancellationToken));

        Assert.Same(sinkFailure, thrown);
    }

    [Fact]
    public async Task WithNoReplayCache_ARefusalIsRecordedAloneAsARefusal()
    {
        var logger = new RecordingLogger();
        var handler = new BackChannelLogoutHandler(
            logger, new StubValidator(), new RecordingSink("The session store is unreachable."));

        var result = await handler.HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            "logout_token=" + Token,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.Equal(LogEvents.BackChannelLogout.RequestRefused, Assert.Single(logger.Warnings).EventId.Id);
    }

    // Only a host's own validator can produce a notification naming no token identifier.
    [Fact]
    public async Task ANotificationWithNoTokenIdentifier_ReleasesNothing()
    {
        var logger = new RecordingLogger();
        var cache = new ReleasingCache();
        var handler = new BackChannelLogoutHandler(
            logger,
            new StubValidator(tokenId: null),
            new RecordingSink("The session store is unreachable."),
            cache);

        await handler.HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            "logout_token=" + Token,
            TestContext.Current.CancellationToken);

        Assert.Empty(cache.Released);
        Assert.Equal(LogEvents.BackChannelLogout.RequestRefused, Assert.Single(logger.Warnings).EventId.Id);
    }

    // A canceled request is one of the failures the release answers, so the release must not carry the request's
    // cancellation: a store that honors it would refuse the release at once.
    [Fact]
    public async Task AReleaseAfterACanceledRequest_IsNotCanceledWithIt()
    {
        using var request = CancellationTokenSource.CreateLinkedTokenSource(
            TestContext.Current.CancellationToken);
        await request.CancelAsync();
        var cache = new ReleasingCache();
        var handler = new BackChannelLogoutHandler(
            new RecordingLogger(),
            new StubValidator(),
            new ThrowingSink(new OperationCanceledException(request.Token)),
            cache);

        await Assert.ThrowsAsync<OperationCanceledException>(() => handler.HandleAsync(
            MediaTypeNames.Application.FormUrlEncoded,
            "logout_token=" + Token,
            request.Token));

        Assert.False(Assert.Single(cache.ReleasedWith).IsCancellationRequested);
    }
}
