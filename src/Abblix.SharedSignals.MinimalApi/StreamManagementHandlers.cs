// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SecurityEvents.Delivery;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.SharedSignals.MinimalApi;

/// <summary>
/// The route handlers of the management surface (Adapter): each translates a request into a call on
/// the host-agnostic service and its result back into a response, and nothing else.
/// </summary>
internal static class StreamManagementHandlers
{
    internal static async Task<IResult> CreateStreamAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        CreateStreamRequest request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.CreateStreamAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    /// <summary>
    /// One route, two reads: with "stream_id" the single configuration, without it the list -
    /// where an empty list is a receiver with no streams, never an error
    /// (SSF 1.0 Section 8.1.1.2).
    /// </summary>
    internal static async Task<IResult> GetStreamsAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        [FromQuery(Name = StreamMemberNames.StreamId)] string? streamId,
        CancellationToken cancellationToken)
    {
        if (ReceiverIdOf(http) is not { } receiverId)
        {
            return BearerChallenges.Unauthenticated(http);
        }

        // An unnamed stream is an answer here: "?stream_id=" lists all rather than looking up the empty name.
        return string.IsNullOrEmpty(streamId)
            ? Render(await service.ListStreamsAsync(receiverId, cancellationToken))
            : Render(await service.GetStreamAsync(receiverId, streamId, cancellationToken));
    }

    internal static async Task<IResult> UpdateStreamAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        UpdateStreamRequest request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.UpdateStreamAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    internal static async Task<IResult> ReplaceStreamAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        UpdateStreamRequest request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.ReplaceStreamAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    internal static async Task<IResult> DeleteStreamAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        [FromQuery(Name = StreamMemberNames.StreamId)] string? streamId,
        CancellationToken cancellationToken)
    {
        if (ReceiverIdOf(http) is not { } receiverId)
        {
            return BearerChallenges.Unauthenticated(http);
        }

        // SSF 1.0 section 8.1.1.5 requires stream_id; "?stream_id=" names nothing, invalid_request like a missing one
        // (RFC 6750 section 3.1).
        return string.IsNullOrEmpty(streamId)
            ? BearerChallenges.MissingRequiredParameter(http, StreamMemberNames.StreamId)
            : Render(await service.DeleteStreamAsync(receiverId, streamId, cancellationToken));
    }

    internal static async Task<IResult> GetStatusAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        [FromQuery(Name = StreamMemberNames.StreamId)] string? streamId,
        CancellationToken cancellationToken)
    {
        if (ReceiverIdOf(http) is not { } receiverId)
        {
            return BearerChallenges.Unauthenticated(http);
        }

        // SSF 1.0 section 8.1.2.1: stream_id is REQUIRED, with no list fallback.
        return string.IsNullOrEmpty(streamId)
            ? BearerChallenges.MissingRequiredParameter(http, StreamMemberNames.StreamId)
            : Render(await service.GetStreamStatusAsync(receiverId, streamId, cancellationToken));
    }

    internal static async Task<IResult> UpdateStatusAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        StreamStatus request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.UpdateStreamStatusAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    internal static async Task<IResult> AddSubjectAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        AddSubjectRequest request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.AddSubjectAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    internal static async Task<IResult> RemoveSubjectAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        RemoveSubjectRequest request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.RemoveSubjectAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    internal static async Task<IResult> RequestVerificationAsync(
        HttpContext http,
        [FromServices] StreamManagementService service,
        VerificationRequest request,
        CancellationToken cancellationToken)
        => ReceiverIdOf(http) is { } receiverId
            ? Render(await service.RequestVerificationAsync(receiverId, request, cancellationToken))
            : BearerChallenges.Unauthenticated(http);

    internal static async Task<IResult> PollAsync(
        HttpContext http,
        [FromServices] IStreamStore store,
        [FromServices] PollEndpointHandler handler,
        string streamId,
        PollRequest request,
        CancellationToken cancellationToken)
    {
        if (ReceiverIdOf(http) is not { } receiverId)
        {
            return BearerChallenges.Unauthenticated(http);
        }

        return await store.FindAsync(receiverId, streamId, cancellationToken) is { } stream
            ? Results.Json(await handler.HandleAsync(stream, request, cancellationToken))
            : Results.NotFound();
    }

    private static string? ReceiverIdOf(HttpContext context)
        => (context.RequestServices.GetService<SharedSignalsEndpointOptions>()
                ?? SharedSignalsEndpointRouteBuilderExtensions.DefaultEndpointOptions)
            .ReceiverIdSelector(context);

    internal static IResult Render<TBody>(ManagementResult<TBody> result)
        => result.Body is { } body
            ? Results.Json(body, statusCode: (int)result.StatusCode)
            : Results.StatusCode((int)result.StatusCode);
}
