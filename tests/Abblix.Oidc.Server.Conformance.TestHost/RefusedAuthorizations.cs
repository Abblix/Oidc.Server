// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// Refusing grants nothing to every request of that session, which the client is told as access_denied (OpenID
// Connect Core 1.0 section 3.1.2.6): the suite's later requests arrive with no login page.
public sealed class RefusedAuthorizations(IUserConsentsProvider inner, TimeProvider clock) : IUserConsentsProvider
{
    private static readonly ConcurrentDictionary<string, bool> RefusingSessions = new(StringComparer.Ordinal);

    public static void RefuseIn(string sessionId) => RefusingSessions[sessionId] = true;

    public Task<UserConsents> GetUserConsentsAsync(
        TenantDefinition tenant, ValidAuthorizationRequest request, AuthSession authSession)
    {
        if (RefusingSessions.ContainsKey(authSession.SessionId))
            return Task.FromResult(new UserConsents { GivenAt = clock.GetUtcNow() });

        return inner.GetUserConsentsAsync(tenant, request, authSession);
    }
}
