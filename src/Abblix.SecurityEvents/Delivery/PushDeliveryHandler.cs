// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net.Http.Headers;
using Abblix.Jwt.ReplayPrevention;
using Abblix.SecurityEvents.Validation;

namespace Abblix.SecurityEvents.Delivery;

/// <summary>
/// The host-agnostic core of a push delivery endpoint (RFC 8935): one method from the raw
/// transmission - content type and body - to the <see cref="PushDeliveryResult"/> the transport
/// renders. A host adapter owns routing and transmitter authentication; this type owns everything
/// the specifications say about the SET itself.
/// </summary>
/// <remarks>
/// <para>
/// The order inside is the security order. Validation decides first, so an attacker cannot burn
/// replay identifiers with forgeries; the sink then consumes what validation let through; and only
/// a token the sink accepted is written to the replay cache. Nothing on this path READS that cache,
/// so a redelivery reaches the sink again - RFC 8935 Section 2 lets a transmitter redeliver
/// regardless of earlier responses, and <see cref="ISecurityEventSink"/> answers for it by
/// requiring idempotent processing. Why the write cannot come earlier is on <c>RecordAsync</c>.
/// </para>
/// <para>
/// Nothing here knows which profile of SET it carries. RFC 8935 is a delivery specification and
/// the kinds it delivers are somebody else's business, so the three things that differ between
/// consumers - the validation profile, what that profile expects, and where events land - arrive
/// as parameters. The consumer's own registration binds them, which is also why the profile
/// cannot be named by a keyed-service attribute here: an attribute takes a compile-time constant,
/// and the key belongs to whoever registers this.
/// </para>
/// </remarks>
/// <param name="validator">
/// The validation pipeline, which the registering consumer resolves from its OWN named profile -
/// never the host's plain family, which another consumer of security event tokens may have shaped
/// to refuse every SET of this kind.</param>
/// <param name="options">What that consumer expects of every token it accepts.</param>
/// <param name="sink">Where validated events land.</param>
/// <param name="replayCache">
/// Tells first deliveries from repeats; null runs without replay tracking, leaving idempotency
/// entirely to the sink's contract.</param>
public sealed class PushDeliveryHandler(
    ISecurityEventTokenValidator validator,
    SecurityEventTokenValidationOptions options,
    ISecurityEventSink sink,
    IReplayCache? replayCache = null)
{
    /// <summary>
    /// Handles one push transmission.
    /// </summary>
    /// <param name="contentType">The request's Content-Type header, as received.</param>
    /// <param name="body">The request body: one SET in compact serialization.</param>
    /// <param name="cancellationToken">Cancels validation I/O and processing.</param>
    public async Task<PushDeliveryResult> HandleAsync(
        string? contentType,
        string? body,
        CancellationToken cancellationToken = default)
    {
        // RFC 8935 section 2.1: application/secevent+jwt, parsed as a media type so a charset parameter does not fail.
        if (!MediaTypeHeaderValue.TryParse(contentType, out var mediaType)
            || !string.Equals(
                mediaType.MediaType,
                SecurityEventTokenMediaTypes.SecurityEventToken,
                StringComparison.OrdinalIgnoreCase))
        {
            return PushDeliveryResult.BadRequest(new DeliveryError(
                DeliveryErrorCodes.InvalidRequest,
                $"The transmission arrived as '{contentType ?? "(no content type)"}', where RFC 8935 "
                + $"Section 2.1 requires '{SecurityEventTokenMediaTypes.SecurityEventToken}'."));
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            return PushDeliveryResult.BadRequest(new DeliveryError(
                DeliveryErrorCodes.InvalidRequest,
                "The transmission carries no SET: the request body is the token itself "
                + "(RFC 8935 Section 2.1)."));
        }

        // The body is the SET itself; a line break a transmitter ends it with is not part of the token
        var verdict = await validator.ValidateAsync(body.Trim(), options, cancellationToken);
        if (verdict.TryGetFailure(out var error))
        {
            return PushDeliveryResult.BadRequest(new DeliveryError(
                DeliveryErrorCodes.FromValidationError(error.Code),
                error.Description));
        }

        var validated = verdict.GetSuccess();

        if (WhyUntrackable(validated.Token) is { } untrackable)
            return PushDeliveryResult.BadRequest(untrackable);

        var refusal = await sink.ConsumeAsync(validated, cancellationToken);
        if (refusal is not null)
            return PushDeliveryResult.BadRequest(refusal);

        await RecordAsync(validated, cancellationToken);
        return PushDeliveryResult.Accepted;
    }

    /// <summary>
    /// Why replay accounting could not record this token, or <c>null</c> when it can or no cache is registered.
    /// </summary>
    /// <remarks>
    /// Asked before the sink, so an event is never acted on and then left unrecorded.
    /// </remarks>
    private DeliveryError? WhyUntrackable(SecurityEventToken token)
    {
        if (replayCache is null)
            return null;

        // Only a weakened profile lets an envelope lack these; a token replay accounting cannot track fails closed.
        if (token is not { Issuer: not null, JwtId: not null, IssuedAt: { } issuedAt })
        {
            return new DeliveryError(
                DeliveryErrorCodes.InvalidRequest,
                "The SET lacks an envelope claim replay accounting keys on: 'iss', 'jti' and "
                + "'iat' are REQUIRED (RFC 8417 Section 2.2).");
        }

        return ReplayIdentifier.CanOutlast(issuedAt, options.ReplayRetention)
            ? null
            : new DeliveryError(
                DeliveryErrorCodes.InvalidRequest,
                $"The SET was issued at {issuedAt:O}, too far ahead to be remembered for the replay window.");
    }

    /// <summary>
    /// Records an accepted token, so a host reading the cache sees what this receiver consumed.
    /// </summary>
    /// <remarks>
    /// After the sink, never before it. A reservation made first stands whatever the sink then
    /// answers, so a delivery the sink refused would be remembered as handled - and the
    /// transmitter's retry, which RFC 8935 Section 2 both permits and expects, would be answered
    /// 202 without the sink ever seeing the event. That is the one path in this handler that loses
    /// a security event outright while reporting success.
    /// <para>
    /// The consequence is that a repeat reaches the sink again rather than being short-circuited
    /// here. That is what <see cref="ISecurityEventSink"/> already requires of it - "Processing
    /// must be idempotent".
    /// </para>
    /// </remarks>
    private async Task RecordAsync(
        ValidatedSecurityEventToken validated, CancellationToken cancellationToken)
    {
        if (replayCache is null)
            return;

        var token = validated.Token;
        if (token is { Issuer: { } issuer, JwtId: { } jwtId, IssuedAt: { } issuedAt })
        {
            await replayCache.TryReserveAsync(
                ReplayIdentifier.ForToken(issuer, jwtId),
                issuedAt + options.ReplayRetention,
                cancellationToken);
        }
    }
}
