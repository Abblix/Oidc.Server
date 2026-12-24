// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.Authorization.Validation;

/// <summary>
/// Records the authentication levels a <c>claims</c> request requires of the ID token (OpenID Connect Core 1.0
/// Section 5.5.1.1), so the endpoint can honour them when it chooses a session, and refuses qualifiers no
/// authentication could satisfy.
/// </summary>
public class RequiredAuthContextClassRefValidator : SyncAuthorizationContextValidatorBase
{
    /// <inheritdoc />
    protected override AuthorizationRequestValidationError? Validate(AuthorizationValidationContext context)
    {
        var required = context.Request.Claims.RequiredAuthContextClassRefs();
        if (required.TryGetFailure(out var reason))
            return context.InvalidRequest(reason);

        // An empty requirement is normalized to null, so "no level required" reads one way everywhere.
        context.RequiredAuthContextClassRefs = required.GetSuccess() is { Length: > 0 } levels ? levels : null;
        return null;
    }
}
