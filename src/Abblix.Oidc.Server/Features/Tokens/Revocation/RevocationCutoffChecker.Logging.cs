// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.Tokens.Revocation;

partial class RevocationCutoffChecker
{
    // Information: a revoked token caught is the control working. The issue time tells whether the token predates
    // the revocation.
    [LoggerMessage(
        EventId = LogEvents.Revocation.RevocationCutoffChecker.TokenRefusedByCutoff,
        Level = LogLevel.Information,
        Message = "Refused a token issued at {IssuedAt} by a {Scope} revocation cutoff")]
    private partial void LogTokenRefusedByCutoff(RevocationScope Scope, DateTimeOffset IssuedAt);

    // Warning: nothing was revoked, the cause is configuration (salt, sector, deleted client), and without this
    // line it would look like a revocation.
    [LoggerMessage(
        EventId = LogEvents.Revocation.RevocationCutoffChecker.SubjectCouldNotBeResolved,
        Level = LogLevel.Warning,
        Message = "Refused a token of client {ClientId}: its subject could not be resolved, so no revocation "
                  + "cutoff could be ruled out. Check that the client still exists and that its pairwise "
                  + "settings have not changed since the token was issued")]
    private partial void LogSubjectCouldNotBeResolved(Sanitized ClientId);

    // Without it a revoked user just stops getting through. The session id, not the subject, tells their refusals
    // apart and names only one sign-in.
    [LoggerMessage(
        EventId = LogEvents.Revocation.RevocationCutoffChecker.SessionRefusedByCutoff,
        Level = LogLevel.Information,
        Message = "Refused session {SessionId}, authenticated at {AuthenticationTime}, "
                  + "by a {Scope} revocation cutoff")]
    private partial void LogSessionRefusedByCutoff(
        Sanitized SessionId, DateTimeOffset AuthenticationTime, RevocationScope Scope);

    // The redemption side of a cutoff at one client: a code or a device authorization the end user approved
    // before withdrawing consent from that client. The client is named, since it is what the revocation named.
    [LoggerMessage(
        EventId = LogEvents.Revocation.RevocationCutoffChecker.GrantRefusedByCutoff,
        Level = LogLevel.Information,
        Message = "Refused a grant of client {ClientId}, authorized at {AuthorizedAt}, "
                  + "by a {Scope} revocation cutoff")]
    private partial void LogGrantRefusedByCutoff(Sanitized ClientId, DateTimeOffset AuthorizedAt, RevocationScope Scope);
}
