// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;

partial class PushModeCompletionHandler
{
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GeneratingTokens,
        Level = LogLevel.Information,
        Message = "Generating and delivering tokens via CIBA push mode for auth_req_id: {AuthReqId}")]
    private partial void LogGeneratingTokens(string AuthReqId);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.TokensDelivered,
        Level = LogLevel.Information,
        Message = "Tokens delivered via CIBA push mode for auth_req_id: {AuthReqId}")]
    private partial void LogTokensDelivered(string AuthReqId);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.TokenGenerationFailed,
        Message = "Failed to generate tokens for CIBA push mode, auth_req_id: {AuthReqId}, Error: {ErrorCode}")]
    private partial void LogTokenGenerationFailed(LogLevel level, string AuthReqId, string ErrorCode);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.PushDeliveryFailed,
        Level = LogLevel.Warning,
        Message = "CIBA push delivery failed for auth_req_id: {AuthReqId}. The tokens were minted and " +
                  "are gone - nothing retries them, and the request was taken before minting, so nothing " +
                  "is left to complete again: recovering means asking the end user.")]
    private partial void LogPushDeliveryFailed(string AuthReqId);

    /// <summary>
    /// The validator's own words, which the client never sees.
    /// </summary>
    /// <remarks>
    /// The grant holds an entry the deployment will not issue, and whoever has to act on it is an operator rather than the client. The client is sent access_denied with a fixed
    /// description, never these words - which is why this record is the only account of the reason anybody
    /// gets.
    /// </remarks>
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GrantedAuthorizationDetailsRefused,
        Level = LogLevel.Warning,
        Message = "The per-type validators will not issue the authorization_details completing " +
                  "auth_req_id {AuthReqId}, so it is refused. ClientId: {ClientId}, reason: {Reason}")]
    private partial void LogGrantedAuthorizationDetailsRefused(
        string AuthReqId, string ClientId, string Reason);

    // Warning: the host raised the deployment's or the client's profile while the request was pending, and the client
    // has to move to the poll or ping mode
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.DeliveryRefusedByProfile,
        Level = LogLevel.Warning,
        Message = "The security profile of client {ClientId} does not admit the push mode, so the request " +
                  "auth_req_id {AuthReqId} was answered with transaction_failed and no tokens were issued")]
    private partial void LogDeliveryRefusedByProfile(string AuthReqId, string ClientId);

    // Warning: the client was registered again with another notification endpoint while the request was pending.
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.EndpointNotTheOneRequested,
        Level = LogLevel.Warning,
        Message = "Client {ClientId} no longer holds the notification endpoint auth_req_id {AuthReqId} was taken for, " +
                  "so the request was answered with transaction_failed and no tokens were issued")]
    private partial void LogEndpointNotTheOneRequested(string AuthReqId, string ClientId);

    // Information: a revoked grant refused is the control working. The request is named, since the revocation
    // checker's own line names the session or the client and not the request a client complains about.
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GrantRevoked,
        Level = LogLevel.Information,
        Message = "A revocation refused the grant completing auth_req_id {AuthReqId} of client {ClientId}, so the " +
                  "client was sent access_denied and no tokens were issued")]
    private partial void LogGrantRevoked(string AuthReqId, string ClientId);

    /// <summary>
    /// The check of the granted authorization_details failed with an exception, a fault in the host's code,
    /// and the client was told the transaction failed.
    /// </summary>
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.GrantedAuthorizationDetailsFaulted,
        Level = LogLevel.Error,
        Message = "Checking the authorization_details completing auth_req_id {AuthReqId} failed, so the " +
                  "client was told the transaction failed. ClientId: {ClientId}")]
    private partial void LogGrantedAuthorizationDetailsFaulted(
        Exception exception, string AuthReqId, string ClientId);

    /// <summary>
    /// Issuing the tokens of a taken push request threw, and the client was told the transaction failed.
    /// </summary>
    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.TokenIssuanceFaulted,
        Level = LogLevel.Error,
        Message = "Issuing the tokens of auth_req_id {AuthReqId} failed, so the client was told the transaction " +
                  "failed. ClientId: {ClientId}")]
    private partial void LogTokenIssuanceFaulted(Exception exception, string AuthReqId, string ClientId);

    [LoggerMessage(
        EventId = LogEvents.Device.PushModeCompletionHandler.RevocationCheckFaulted,
        Level = LogLevel.Error,
        Message = "Checking whether a revocation refuses the grant completing auth_req_id {AuthReqId} failed, so the " +
                  "client {ClientId} was told the transaction failed")]
    private partial void LogRevocationCheckFaulted(Exception exception, string AuthReqId, string ClientId);
}
