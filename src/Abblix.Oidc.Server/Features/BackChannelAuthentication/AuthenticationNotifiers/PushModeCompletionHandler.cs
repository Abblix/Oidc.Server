// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;

/// <summary>
/// Handles CIBA push mode token delivery where tokens are sent directly to the client's notification endpoint
/// immediately upon authentication completion.
/// In push mode the request is taken from storage, then its tokens are generated and delivered via HTTP POST.
/// </summary>
/// <param name="logger">Logger for tracking notification events.</param>
/// <param name="storage">Storage for authentication requests.</param>
/// <param name="subjectTypeConverter">Seals a session's subject the way the requesting client sees it,
/// so the end user who authenticated can be compared against the one the request named.</param>
/// <param name="notificationService">Service for delivering tokens to client endpoint.</param>
/// <param name="tokenRequestProcessor">Processor for generating tokens.</param>
/// <param name="authorizationDetailsPolicy">The per-type validators, asked before delivery whether
/// the grant the host completed with is still one the deployment will issue.</param>
/// <param name="cutoffChecker">Asked before minting whether a revocation refuses the session, as the token
/// endpoint asks for a poll or ping client. A derived handler that passes none does not get this check.</param>
/// <param name="options">Carries the deployment's security profile. A derived handler that passes none is held to
/// the client's own profile alone.</param>
/// <param name="fingerprints">Names a CIBA request id in a record by its fingerprint. Without it the fingerprints of
/// this component match only one another.</param>
public partial class PushModeCompletionHandler(
    ILogger<PushModeCompletionHandler> logger,
    IBackChannelRequestStorage storage,
    ISubjectTypeConverter subjectTypeConverter,
    INotificationDeliveryService notificationService,
    ITokenRequestProcessor tokenRequestProcessor,
    IAuthorizationDetailsPolicy authorizationDetailsPolicy,
    IRevocationCutoffChecker? cutoffChecker = null,
    IOptions<OidcOptions>? options = null,
    CredentialFingerprints? fingerprints = null)
    : AuthenticationCompletionHandler(logger, storage, subjectTypeConverter, fingerprints: fingerprints)
{
    private readonly ILogger<AuthenticationCompletionHandler> _logger = logger;

    /// <summary>
    /// Removes the request rather than denying it, because a push client never polls.
    /// </summary>
    /// <remarks>
    /// A denied request this client cannot read is an orphan sitting in storage until it expires. CIBA Core 1.0 Section 10.3.1 has the outcome
    /// travel to a push client through the notification endpoint, and this server does not send an error
    /// payload there - so nothing is delivered either way, and the difference is only what is left behind.
    /// </remarks>
    protected override Task RefuseAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        TimeSpan expiresIn)
        => TakeRequestAsync(authenticationRequestId);

    /// <summary>
    /// Handles push mode token delivery: takes the request, then mints the tokens and posts them to the client. The take
    /// decides between two callers answering at once, and leaves no record behind, a failed delivery included.
    /// </summary>
    /// <param name="authenticationRequestId">The authentication request identifier.</param>
    /// <param name="request">The authenticated request containing the authorized grant.</param>
    /// <param name="clientInfo">Client information for token generation.</param>
    /// <param name="expiresIn">Unused: push leaves no record behind.</param>
    protected override async Task HandleDeliveryAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn)
    {
        if (!ValidateNotificationConfiguration(
            request.ClientNotificationEndpoint,
            request.ClientNotificationToken,
            BackchannelTokenDeliveryModes.Push,
            clientInfo.ClientId,
            authenticationRequestId))
        {
            // Removed rather than denied, for the reason RefuseAsync above states: this client never
            // polls, so a denied request it cannot read is an orphan waiting out its expiry.
            await RefuseAsync(authenticationRequestId, request, expiresIn);
            return;
        }

        // The profile may have been raised since the client started the request. A poll or ping client meets it
        // again at the token endpoint, a push client only here.
        var requirements = SecurityProfileRequirements.For(
            clientInfo, options?.Value.DefaultSecurityProfile ?? ClientSecurityProfile.None);
        if (SecurityProfileConsistency.FindTokenDeliveryViolations(
                BackchannelTokenDeliveryModes.Push, requirements).Count > 0)
        {
            LogDeliveryRefusedByProfile(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await RefuseAsync(authenticationRequestId, request, expiresIn);
            return;
        }

        // The tokens of a pairwise client go only to the notification endpoint it holds now
        if (!PairwiseSectors.AdmitsPushDeliveredTo(clientInfo, request.ClientNotificationEndpoint))
        {
            LogEndpointNotTheOneRequested(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await RefuseAsync(authenticationRequestId, request, expiresIn);
            return;
        }

        // Asked here because a push client never reaches the token endpoint, where RevokedSessionValidator
        // asks the same of a poll or ping client.
        if (cutoffChecker != null &&
            await cutoffChecker.IsSessionRefusedAsync(request.AuthorizedGrant.AuthSession))
        {
            LogGrantRevoked(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await RefuseAsync(authenticationRequestId, request, expiresIn);
            return;
        }

        // The per-type validators, asked HERE because this is where a push grant is spent. Poll and ping
        // reach the same question at the token endpoint when their client redeems; a push client never
        // goes there, so without this the content of an entry whose type was requested - a raised amount,
        // a widened set of accounts - is never judged for push at all, while the identical client in
        // another mode is refused.
        //
        // Asked after the configuration check rather than before it, so a client that cannot be delivered
        // to does not spend a validator's round trip, and so the log names the fault an operator has to
        // fix first. Both outcomes remove the request either way.
        //
        // The refusal's own error code is discarded, unlike at the token endpoint: nothing carries an
        // error to a push client. CIBA Core 1.0 Section 10.3.1 has the outcome travel through the
        // notification endpoint, and this server sends no error payload there.
        //
        // No cancellation token, because nothing on the path from the router down carries one.
        if (await authorizationDetailsPolicy.RefuseAsync(
                request.AuthorizedGrant, clientInfo, CancellationToken.None) is { } refusal)
        {
            LogGrantedAuthorizationDetailsRefused(
                FingerprintOf(authenticationRequestId), clientInfo.ClientId, refusal.Reason);

            await RefuseAsync(authenticationRequestId, request, expiresIn);
            return;
        }

        // Taken before anything is minted, so of two callers answering at once one delivers and the other is refused.
        // The checks above come first, so a fault in one of them leaves the request to be answered again
        if (await TakeRequestAsync(authenticationRequestId) is null)
            throw ClaimLost(authenticationRequestId);

        LogGeneratingTokens(FingerprintOf(authenticationRequestId));

        var tokenRequest = new TokenRequest
        {
            GrantType = GrantTypes.Ciba,
            AuthenticationRequestId = authenticationRequestId,
        };

        // Says out loud that this is a push delivery, and hands over the identifier in the same breath.
        // It is what turns on the two bindings CIBA Core 1.0 Section 10.3.1 requires here and nowhere
        // else. Stated rather than left to be derived downstream, for the reasons PushDeliveryBindings
        // sets out.
        var validTokenRequest = new ValidTokenRequest(
            tokenRequest,
            request.AuthorizedGrant,
            clientInfo,
            [],
            [],
            PushDeliveryOf: authenticationRequestId);

        var tokenResult = await tokenRequestProcessor.ProcessAsync(validTokenRequest);

        await tokenResult.MatchAsync<object?>(
            async tokens =>
            {
                var payload = new BackChannelPushNotificationRequest
                {
                    AuthenticationRequestId = authenticationRequestId,
                    AccessToken = tokens.AccessToken.EncodedJwt,
                    TokenType = tokens.TokenType,
                    ExpiresIn = tokens.ExpiresIn,
                    IdToken = tokens.IdToken?.EncodedJwt,
                    RefreshToken = tokens.RefreshToken?.EncodedJwt,
                };

                var delivered = await notificationService.SendAsync(
                    request.ClientNotificationEndpoint,
                    request.ClientNotificationToken,
                    payload,
                    BackchannelTokenDeliveryModes.Push);

                // The tokens of a failed delivery are dropped with this lambda and nothing retries them
                if (delivered)
                    LogTokensDelivered(FingerprintOf(authenticationRequestId));
                else
                    LogPushDeliveryFailed(FingerprintOf(authenticationRequestId));

                return null;
            },
            error =>
            {
                // The formatter that refused the JWT has already logged the cause at its own level
                LogTokenGenerationFailed(
                    error is ClientJwtRefusal ? LogLevel.Information : LogLevel.Error,
                    FingerprintOf(authenticationRequestId),
                    error.Error);
                return Task.FromResult<object?>(null);
            });
    }
}
