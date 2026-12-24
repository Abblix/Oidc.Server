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
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.EndSession.Validation;

/// <summary>
/// Enforces the end-user confirmation step of OpenID Connect RP-Initiated Logout 1.0 section 2: the OP "MUST ask the
/// End-User this question if an id_token_hint was not provided or if the supplied ID Token does not belong to the
/// current OP session with the RP and/or currently logged in End-User". A request that has to be asked is answered
/// <see cref="ErrorCodes.ConfirmationRequired"/> until the host echoes back <c>confirmed=true</c>.
/// </summary>
/// <param name="authSessionService">Answers which session the user agent currently holds. Without it no hint is
/// known to belong to that session, so the end user is asked.</param>
/// <param name="subjectTypeConverter">Seals the session's subject the way the hint's client sees it, so a pairwise
/// client's own spelling of the end user is what the hint is compared against.</param>
/// <param name="requestInfoProvider">Tells the method that carried the end user's answer.</param>
/// <param name="options">Tells whether the answer is taken only from a <c>POST</c>.</param>
public class ConfirmationValidator(
    IAuthSessionService? authSessionService = null,
    ISubjectTypeConverter? subjectTypeConverter = null,
    IRequestInfoProvider? requestInfoProvider = null,
    IOptions<OidcOptions>? options = null) : IEndSessionContextValidator
{
    /// <inheritdoc />
    public async Task<OidcError?> ValidateAsync(EndSessionValidationContext context)
    {
        AuthSession? authSession = null;
        if (authSessionService != null)
        {
            // Asked of the session the request would end. With none there is nothing to end and nobody to ask.
            authSession = await authSessionService.AuthenticateAsync();
            if (authSession == null)
                return null;
        }

        if (context.Request.Confirmed == true && MethodMayConfirm())
            return null;

        if (BelongsToTheCurrentSession(context, authSession))
            return null;

        return new OidcError(
            ErrorCodes.ConfirmationRequired,
            "The request requires to be confirmed by user");
    }

    /// <summary>
    /// Whether the end user's answer may arrive by the method of the current request.
    /// </summary>
    private bool MethodMayConfirm()
        => options?.Value.RequirePostForLogoutConfirmation != true ||
           string.Equals(requestInfoProvider?.RequestMethod, HttpMethod.Post.Method, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether the hint belongs to <paramref name="authSession"/>: issued to a client of that session, about its
    /// end user.
    /// </summary>
    /// <remarks>
    /// Section 2 leaves a hint whose <c>sid</c> names another session "suspect" and lets the OP decline it. Asking
    /// instead keeps a logout working for an end user whose hint is merely stale.
    /// <para>
    /// This server states <c>sid</c> only to a client told the session at logout, so the ID tokens of every other
    /// client name no session. Section 2 has the OP accept a hint when "the RP identified by the ID Token's aud claim
    /// and/or sid claim has a current session", so such a hint belongs to the current session when its client is
    /// one this session signed in to, as <see cref="AuthSession.AffectedClientIds"/> records, and when it was issued
    /// for the authentication that began this session. The time tells this session apart from another of the same end
    /// user that the same client signed in to, whose ID tokens are otherwise alike: <c>auth_time</c> is "Time when the
    /// End-User authentication occurred" (OpenID Connect Core 1.0 section 2), stated in whole seconds, and this server
    /// writes the session's own time into every ID token it issues. A hint issued before the end user authenticated
    /// again within the same session is therefore asked about, which section 2 allows, since the OP "SHOULD ask" in
    /// every case.
    /// </para>
    /// </remarks>
    private bool BelongsToTheCurrentSession(EndSessionValidationContext context, AuthSession? authSession)
    {
        if (authSession is null ||
            context is not { IdToken.Payload: { Subject: { } subject } hint, ClientInfo: { } clientInfo } ||
            subjectTypeConverter?.Names(authSession, [subject], clientInfo) != true)
        {
            return false;
        }

        if (hint.SessionId is { } sessionId)
            return string.Equals(sessionId, authSession.SessionId, StringComparison.Ordinal);

        return hint.AuthenticationTime is { } authenticationTime &&
               authenticationTime.ToUnixTimeSeconds() == authSession.AuthenticationTime.ToUnixTimeSeconds() &&
               authSession.AffectedClientIds.Contains(clientInfo.ClientId);
    }
}
