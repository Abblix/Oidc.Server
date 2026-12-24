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
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;

/// <summary>
/// Handles CIBA push mode token delivery where tokens are sent directly to the client's notification endpoint
/// immediately upon authentication completion.
/// In push mode the request is taken from storage, then tokens are generated and delivered via HTTP POST; a
/// request that ends without tokens is answered with the error payload of CIBA Core 1.0 section 12.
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
/// <param name="clock">Tells whether a request's expiry has come, the system clock when not given.</param>
public partial class PushModeCompletionHandler(
    ILogger<PushModeCompletionHandler> logger,
    IBackChannelRequestStorage storage,
    ISubjectTypeConverter subjectTypeConverter,
    INotificationDeliveryService notificationService,
    ITokenRequestProcessor tokenRequestProcessor,
    IAuthorizationDetailsPolicy authorizationDetailsPolicy,
    IRevocationCutoffChecker? cutoffChecker = null,
    IOptions<OidcOptions>? options = null,
    CredentialFingerprints? fingerprints = null,
    TimeProvider? clock = null)
    : AuthenticationCompletionHandler(logger, storage, subjectTypeConverter, statusNotifier: null, fingerprints, clock)
{
    private readonly ILogger<AuthenticationCompletionHandler> _logger = logger;

    private static readonly OidcError RefusedGrant =
        new(ErrorCodes.AccessDenied, "The grant carries authorization_details that were refused");

    private static readonly OidcError RevokedGrant =
        new(ErrorCodes.AccessDenied, "The grant was revoked");

    private static readonly OidcError TokensNotIssued =
        new(ErrorCodes.TransactionFailed, "Tokens could not be issued for the authenticated request");

    /// <summary>
    /// Takes the request and sends the client the error, because a push client never polls.
    /// </summary>
    /// <remarks>
    /// A denied request this client cannot read is an orphan sitting in storage until it expires. CIBA Core
    /// 1.0 section 12 has the outcome travel to a push client through its notification endpoint, as an error
    /// payload - sent only by whoever took the request, the same claim delivery makes before it mints, so a
    /// refusal and a delivery racing each other answer the client once between them.
    /// </remarks>
    /// <param name="authenticationRequestId">The request refused.</param>
    /// <param name="request">The request, carrying where and with which token the client is notified.</param>
    /// <param name="refusal">The error sent.</param>
    /// <param name="expiresIn">Unused: nothing is left behind to expire.</param>
    protected override async Task RefuseAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        OidcError refusal,
        TimeSpan expiresIn)
    {
        await ClaimAsync(authenticationRequestId);
        await RefuseTakenAsync(authenticationRequestId, request, refusal, expiresIn);
    }

    /// <summary>
    /// Removes the request and tells the client nothing.
    /// </summary>
    /// <remarks>
    /// Called for every refusal once the request is taken, so it finds none to remove then, and the client is sent the
    /// error after it returns or throws.
    /// </remarks>
    protected override Task RefuseAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        TimeSpan expiresIn)
        => TakeRequestAsync(authenticationRequestId);

    private async Task ClaimAsync(string authenticationRequestId)
    {
        if (await TakeRequestAsync(authenticationRequestId) is null)
            throw ClaimLost(authenticationRequestId);
    }

    private async Task RefuseTakenAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        OidcError refusal,
        TimeSpan expiresIn)
    {
        try
        {
            await RefuseAsync(authenticationRequestId, request, expiresIn);
        }
        finally
        {
            // The request is gone by now, so a fault above leaves this the only answer the client can still get
            await SendErrorAsync(authenticationRequestId, request, refusal);
        }
    }

    /// <summary>
    /// Handles push mode token delivery: takes the request, then mints the tokens and posts them to the client.
    /// </summary>
    /// <remarks>
    /// The request is TAKEN before anything is minted, and the take is the claim. It is the one operation on
    /// the store that decides between two callers, so of two completions arriving together exactly one proceeds
    /// and the client is answered once: with tokens, or with an error, never both. Whoever finds the request already
    /// gone - the rival, or a store that let the claim expire - is refused as not pending, so no host is told it
    /// answered a request somebody else did.
    /// <para>
    /// Nothing is left behind on any path. A second completion finds no record and is refused the way every
    /// answer to a missing request is; a delivery that fails drops the tokens just minted, and the recovery is
    /// to ask the end user again.
    /// </para>
    /// </remarks>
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
            // Removed rather than denied: this client never polls, so a denied request it cannot read is an
            // orphan waiting out its expiry, and with nowhere to send it no error reaches the client either.
            await ClaimAsync(authenticationRequestId);
            await RefuseAsync(authenticationRequestId, request, expiresIn);
            return;
        }

        await ClaimAsync(authenticationRequestId);

        // Asked here, as a push client never redeems: otherwise a raised profile or a revocation would
        // refuse in poll or ping but not in push.
        if (await RefusedBeforeRedeemingAsync(authenticationRequestId, request, clientInfo, expiresIn))
            return;

        // Per-type validators run here, as a push client never redeems. CIBA Core 1.0 section 12 limits the error
        // codes, so their reason goes to the log. No cancellation token reaches this path.
        GrantRefusal? refusal;
        try
        {
            refusal = await authorizationDetailsPolicy.RefuseAsync(
                request.AuthorizedGrant,
                request.RequestedAuthorizationDetails,
                clientInfo,
                CancellationToken.None);
        }
        catch (Exception exception)
        {
            // A throwing validator is a host fault; the request is taken and never polled, so the client is told the
            // transaction failed before the fault reaches the host.
            LogGrantedAuthorizationDetailsFaulted(exception, FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await SendErrorAsync(authenticationRequestId, request, TokensNotIssued);
            throw;
        }

        if (refusal is { } refused)
        {
            LogGrantedAuthorizationDetailsRefused(
                FingerprintOf(authenticationRequestId), clientInfo.ClientId, refused.Reason);

            await RefuseTakenAsync(authenticationRequestId, request, RefusedGrant, expiresIn);
            return;
        }

        LogGeneratingTokens(FingerprintOf(authenticationRequestId));

        var tokenResult = await IssueTokensAsync(authenticationRequestId, request, clientInfo);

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

                // The tokens of a failed delivery are dropped with this lambda and nothing retries them.
                if (delivered)
                    LogTokensDelivered(FingerprintOf(authenticationRequestId));
                else
                    LogPushDeliveryFailed(FingerprintOf(authenticationRequestId));

                return null;
            },
            async error =>
            {
                // A JWT the formatter refused is logged there at the level of its cause, so this record only adds the
                // request it was for; any other failure to issue keeps the error it was logged as before
                LogTokenGenerationFailed(
                    error is ClientJwtRefusal ? LogLevel.Information : LogLevel.Error,
                    FingerprintOf(authenticationRequestId),
                    error.Error);
                await SendErrorAsync(authenticationRequestId, request, TokensNotIssued);
                return null;
            });
    }

    /// <summary>
    /// Refuses a taken request the token endpoint would refuse a poll or ping client redeeming it, its client's profile
    /// first, then a revocation, and between them one whose client moved its notification endpoint. Answers whether it
    /// refused.
    /// </summary>
    private async Task<bool> RefusedBeforeRedeemingAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn)
        => await RefusedByProfileAsync(authenticationRequestId, request, clientInfo, expiresIn) ||
           await RefusedAsMovedAsync(authenticationRequestId, request, clientInfo, expiresIn) ||
           await RefusedAsRevokedAsync(authenticationRequestId, request, clientInfo, expiresIn);

    /// <summary>
    /// Refuses a taken request whose notification endpoint its client no longer holds, telling the client the transaction
    /// failed; answers whether it refused.
    /// </summary>
    /// <remarks>
    /// The identifier the tokens carry is sealed for the client as it is now, while they go to the endpoint it had when
    /// the request was taken, so the two have to be one.
    /// </remarks>
    private async Task<bool> RefusedAsMovedAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn)
    {
        if (PairwiseSectors.AdmitsPushDeliveredTo(clientInfo, request.ClientNotificationEndpoint))
            return false;

        LogEndpointNotTheOneRequested(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
        await RefuseTakenAsync(authenticationRequestId, request, TokensNotIssued, expiresIn);
        return true;
    }

    /// <summary>
    /// Refuses a taken request whose client its profile no longer admits in the push mode, telling the client the
    /// transaction failed; answers whether it refused.
    /// </summary>
    /// <remarks>
    /// The client was admitted when it started the request, at the backchannel authentication endpoint, and the
    /// deployment's default or the client's own profile can be raised before the end user approves. A poll or ping client
    /// meets its profile again where it redeems the request; a push client never redeems, so this is where it does.
    /// FAPI 2.0 Security Profile section 5.3.2.1 and FAPI 1.0 Part 2 section 5.2.2 have the server "only issue
    /// sender-constrained access tokens", which a push delivery cannot bind. CIBA Core 1.0 section 12 keeps
    /// access_denied for "The end-user denied the authorization request" and has transaction_failed for a transaction
    /// "unsuccessful for reasons other than those explicitly defined by access_denied and expired_token".
    /// </remarks>
    private async Task<bool> RefusedByProfileAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn)
    {
        var requirements = SecurityProfileRequirements.For(
            clientInfo, options?.Value.DefaultSecurityProfile ?? ClientSecurityProfile.None);
        if (SecurityProfileConsistency.FindTokenDeliveryViolations(
                clientInfo.BackChannelTokenDeliveryMode, requirements).Count == 0)
        {
            return false;
        }

        LogDeliveryRefusedByProfile(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
        await RefuseTakenAsync(authenticationRequestId, request, TokensNotIssued, expiresIn);
        return true;
    }

    /// <summary>
    /// Refuses a taken request whose grant a revocation refuses, telling the client access_denied, or the
    /// transaction failed when the check itself throws; answers whether it refused.
    /// </summary>
    private async Task<bool> RefusedAsRevokedAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn)
    {
        bool revoked;
        try
        {
            revoked = cutoffChecker != null &&
                await cutoffChecker.IsSessionRefusedAsync(request.AuthorizedGrant.AuthSession);
        }
        catch (Exception exception)
        {
            // The store the cutoffs live in failing. The request is already taken and a push client never polls, so
            // it is told the transaction failed before the fault goes on to the host that completed the request.
            LogRevocationCheckFaulted(exception, FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await SendErrorAsync(authenticationRequestId, request, TokensNotIssued);
            throw;
        }

        if (!revoked)
            return false;

        LogGrantRevoked(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
        await RefuseTakenAsync(authenticationRequestId, request, RevokedGrant, expiresIn);
        return true;
    }

    /// <summary>
    /// Issues the tokens of a taken push request, telling the client the transaction failed when issuing throws.
    /// </summary>
    private async Task<Result<TokenIssued, OidcError>> IssueTokensAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo)
    {
        var tokenRequest = new TokenRequest
        {
            GrantType = GrantTypes.Ciba,
            AuthenticationRequestId = authenticationRequestId,
        };

        // Marking the delivery as push turns on the two bindings CIBA Core 1.0 section 10.3.1 requires here alone.
        var validTokenRequest = new ValidTokenRequest(
            tokenRequest,
            request.AuthorizedGrant,
            clientInfo,
            [],
            [],
            PushDeliveryOf: authenticationRequestId);

        try
        {
            return await tokenRequestProcessor.ProcessAsync(validTokenRequest);
        }
        catch (Exception exception)
        {
            // The request is already taken and a push client never polls, so it is told the transaction failed
            // before the fault goes on to the host that completed the request.
            LogTokenIssuanceFaulted(exception, FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await SendErrorAsync(authenticationRequestId, request, TokensNotIssued);
            throw;
        }
    }

    /// <summary>
    /// Sends the push error payload of CIBA Core 1.0 section 12, by a caller that has taken the request.
    /// </summary>
    /// <remarks>
    /// The only way a push client learns its request ended without tokens. Nothing is sent where the client
    /// registered nowhere to send it.
    /// </remarks>
    private async Task SendErrorAsync(
        string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        OidcError refusal)
    {
        if (!ValidateNotificationConfiguration(
                request.ClientNotificationEndpoint,
                request.ClientNotificationToken,
                BackchannelTokenDeliveryModes.Push,
                request.AuthorizedGrant.Context.ClientId,
                authenticationRequestId))
        {
            return;
        }

        await notificationService.SendAsync(
            request.ClientNotificationEndpoint,
            request.ClientNotificationToken,
            new BackChannelPushErrorNotificationRequest
            {
                AuthenticationRequestId = authenticationRequestId,
                Error = refusal.Error,
                ErrorDescription = refusal.ErrorDescription,
            },
            BackchannelTokenDeliveryModes.Push);
    }
}
