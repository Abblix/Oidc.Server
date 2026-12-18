// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Moq;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// A setup names only the values it cares about: the session and the context match any value unless named
public static class IdentityTokenRequestArg
{
    public static IdentityTokenRequest For(
        ClientInfo client,
        bool includeUserClaims,
        string? authorizationCode,
        string? accessToken,
        string? state,
        AuthSession? session,
        AuthorizationContext? context)
        => Match.Create<IdentityTokenRequest>(request =>
            IsFor(request, client, session, context) &&
            Binds(request, includeUserClaims, authorizationCode, state) &&
            request.AccessToken == accessToken);

    private static bool IsFor(
        IdentityTokenRequest request, ClientInfo client, AuthSession? session, AuthorizationContext? context)
        => request.ClientInfo == client && HasSession(request, session) && HasContext(request, context);

    private static bool HasSession(IdentityTokenRequest request, AuthSession? session)
        => session is null || request.AuthSession == session;

    private static bool HasContext(IdentityTokenRequest request, AuthorizationContext? context)
        => context is null || request.AuthContext == context;

    private static bool Binds(
        IdentityTokenRequest request, bool includeUserClaims, string? authorizationCode, string? state)
        => request.IncludeUserClaims == includeUserClaims &&
           request.AuthorizationCode == authorizationCode &&
           request.State == state;
}
