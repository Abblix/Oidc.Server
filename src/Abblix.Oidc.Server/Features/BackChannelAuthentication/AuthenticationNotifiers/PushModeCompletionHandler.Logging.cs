// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;

partial class PushModeCompletionHandler
{
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GeneratingTokens,
        Level = LogLevel.Information,
        Message = "Generating and delivering tokens via CIBA push mode for auth_req_id: {AuthReqId}")]
    private partial void LogGeneratingTokens(Fingerprint AuthReqId);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.TokensDelivered,
        Level = LogLevel.Information,
        Message = "Tokens delivered via CIBA push mode for auth_req_id: {AuthReqId}")]
    private partial void LogTokensDelivered(Fingerprint AuthReqId);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.TokenGenerationFailed,
        Message = "Failed to generate tokens for CIBA push mode, auth_req_id: {AuthReqId}, Error: {ErrorCode}")]
    private partial void LogTokenGenerationFailed(LogLevel level, Fingerprint AuthReqId, string ErrorCode);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.PushDeliveryFailed,
        Level = LogLevel.Warning,
        Message = "CIBA push delivery failed for auth_req_id: {AuthReqId}. The tokens were minted and " +
                  "are gone - nothing retries them. The request was taken before they were minted, so it " +
                  "cannot be completed again: recovering means asking the end user.")]
    private partial void LogPushDeliveryFailed(Fingerprint AuthReqId);

    /// <summary>
    /// The validator's own words, which the client never sees.
    /// </summary>
    /// <remarks>
    /// A refusal here names a HOST-side defect: the end user approved something the deployment will not
    /// issue, so whoever has to fix it is an operator rather than the client. The client is told nothing
    /// at all, because a push outcome travels through a notification endpoint this server sends no error
    /// payload to - which is why this record is the only account of the refusal anybody gets.
    /// </remarks>
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GrantedAuthorizationDetailsRefused,
        Level = LogLevel.Warning,
        Message = "The per-type validators will not issue the authorization_details completing " +
                  "auth_req_id {AuthReqId}, so it is refused. ClientId: {ClientId}, reason: {Reason}")]
    private partial void LogGrantedAuthorizationDetailsRefused(
        Fingerprint AuthReqId, string ClientId, string Reason);

    // Warning: the client's profile was raised while the request was pending, and the client has to move to the
    // poll or ping mode.
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.DeliveryRefusedByProfile,
        Level = LogLevel.Warning,
        Message = "The security profile of client {ClientId} does not admit the push mode, so the request " +
                  "auth_req_id {AuthReqId} was removed and no tokens were issued")]
    private partial void LogDeliveryRefusedByProfile(Fingerprint AuthReqId, string ClientId);

    // Warning: the client was registered again with another notification endpoint while the request was pending.
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.EndpointNotTheOneRequested,
        Level = LogLevel.Warning,
        Message = "Client {ClientId} no longer holds the notification endpoint auth_req_id {AuthReqId} was taken for, " +
                  "so the request was removed and no tokens were issued")]
    private partial void LogEndpointNotTheOneRequested(Fingerprint AuthReqId, string ClientId);

    // Information: a revoked grant refused is the control working.
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GrantRevoked,
        Level = LogLevel.Information,
        Message = "A revocation refused the grant completing auth_req_id {AuthReqId} of client {ClientId}, so " +
                  "no tokens were issued and the request was removed")]
    private partial void LogGrantRevoked(Fingerprint AuthReqId, string ClientId);
}
