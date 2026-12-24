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
    /// Whether the hint names <paramref name="authSession"/> and its end user.
    /// </summary>
    /// <remarks>
    /// Section 2 leaves a hint whose <c>sid</c> names another session "suspect" and lets the OP decline it. Asking
    /// instead keeps a logout working for an end user whose hint is merely stale.
    /// </remarks>
    private bool BelongsToTheCurrentSession(EndSessionValidationContext context, AuthSession? authSession)
        => authSession is not null &&
           context is { IdToken.Payload: { Subject: { } subject } hint, ClientInfo: { } clientInfo } &&
           subjectTypeConverter?.Names(authSession, [subject], clientInfo) == true &&
           string.Equals(hint.SessionId, authSession.SessionId, StringComparison.Ordinal);
}
