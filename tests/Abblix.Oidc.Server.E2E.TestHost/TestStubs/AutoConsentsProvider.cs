// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.E2E.TestHost.TestStubs;

// With no override, AuthorizationDetails stays null, so the request's validated ones are emitted. Overrides
// travel in a request header: AsyncLocal set on the test thread does not reliably reach the handler thread.
public sealed class AutoConsentsProvider(IHttpContextAccessor httpContextAccessor) : IUserConsentsProvider
{
    public Task<UserConsents> GetUserConsentsAsync(
        Abblix.Oidc.Server.Features.MultiTenancy.TenantDefinition tenant,
        ValidAuthorizationRequest request,
        AuthSession authSession)
    {
        // What validation settled, as the server's own provider grants it: a scope a requested resource declares
        // travels with that resource rather than among the scopes
        var granted = new ConsentDefinition(request.Scope, request.Resources);

        var items = httpContextAccessor.HttpContext?.Items;
        if (items?[TestConsentOverrideMiddleware.PresenceItemKey] is true)
        {
            granted = granted with
            {
                AuthorizationDetails = items[TestConsentOverrideMiddleware.ValueItemKey] as JsonArray,
            };
        }

        var consents = new UserConsents
        {
            Granted = granted,
            Pending = new ConsentDefinition([], []),
        };
        return Task.FromResult(consents);
    }
}
