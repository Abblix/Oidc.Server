// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.E2E.TestHost.TestStubs;

// Returns the subject AutoAuthSessionService signs in, so id_token, userinfo and access token claims agree.
public sealed class StaticUserClaimsProvider : IUserClaimsProvider
{
    public Task<JsonObject?> GetUserClaimsAsync(
        TenantDefinition tenant,
        AuthSession authSession,
        ICollection<string> scope,
        ICollection<KeyValuePair<string, RequestedClaimDetails>>? requestedClaims,
        ClientInfo clientInfo)
    {
        var claims = new JsonObject
        {
            ["sub"] = authSession.Subject,
            ["name"] = "E2E Test User",
            ["email"] = "e2e@example.com",
        };
        return Task.FromResult<JsonObject?>(claims);
    }
}
