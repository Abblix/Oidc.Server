// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// A session the user refused in answers its every request with access_denied (OpenID Connect Core 1.0
// section 3.1.2.6): the suite's later requests arrive with no login page.
public sealed class RefusedAuthorizations(
    IAuthorizationRequestProcessor inner,
    IAuthSessionService sessions) : IAuthorizationRequestProcessor
{
    private static readonly ConcurrentDictionary<string, bool> RefusingSessions = new(StringComparer.Ordinal);

    public static void RefuseIn(string sessionId) => RefusingSessions[sessionId] = true;

    public async Task<AuthorizationResponse> ProcessAsync(ValidAuthorizationRequest request)
    {
        if (await sessions.AuthenticateAsync() is { } session && RefusingSessions.ContainsKey(session.SessionId))
        {
            return new AuthorizationError(
                request.Model,
                ErrorCodes.AccessDenied,
                "The end user refused the request",
                request.ResponseMode,
                request.Model.RedirectUri);
        }

        return await inner.ProcessAsync(request);
    }
}
