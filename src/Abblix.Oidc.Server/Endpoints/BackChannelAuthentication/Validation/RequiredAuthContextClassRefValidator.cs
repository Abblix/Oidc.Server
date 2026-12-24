// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Reads the authentication levels an essential <c>acr</c> in the <c>claims</c> parameter requires, and refuses a
/// request whose qualifiers no authentication could satisfy (OpenID Connect Core 1.0 section 5.5.1.1).
/// </summary>
/// <remarks>
/// The level itself is judged at completion, since nobody has authenticated yet. <c>acr_values</c> is not read here:
/// CIBA Core 1.0 section 7.1 has them be the values the provider "is being requested to use", a preference for the host.
/// </remarks>
public class RequiredAuthContextClassRefValidator : IBackChannelAuthenticationContextValidator
{
    /// <inheritdoc />
    public Task<OidcError?> ValidateAsync(BackChannelAuthenticationValidationContext context)
        => Task.FromResult(Validate(context));

    private static OidcError? Validate(BackChannelAuthenticationValidationContext context)
    {
        var required = context.Request.Claims.RequiredAuthContextClassRefs();
        if (required.TryGetFailure(out var reason))
            return new OidcError(ErrorCodes.InvalidRequest, reason);

        context.RequiredAuthContextClassRefs = required.GetSuccess() is { Length: > 0 } levels ? levels : null;
        return null;
    }
}
