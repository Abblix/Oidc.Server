// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// The scope a token request names, read by every step that judges or acts on it, so each sees the same scope.
/// </summary>
internal static class TokenRequestScope
{
    /// <summary>
    /// The scope the client names in <paramref name="request"/>.
    /// </summary>
    /// <remarks>
    /// A device code or a backchannel request is redeemed by a token request defining no scope (RFC 8628 section 3.4,
    /// CIBA Core 1.0 section 10.1), so a scope it names is an unrecognized parameter the server ignores (RFC 6749
    /// section 3.2): it names none here, and nothing judging the scope refuses such a request for it.
    /// </remarks>
    public static string[] NamedIn(TokenRequest request)
        => request.GrantType is GrantTypes.DeviceAuthorization or GrantTypes.Ciba ? [] : request.Scope;

    /// <summary>
    /// The definitions the server has of the scopes the client names in <paramref name="request"/>.
    /// </summary>
    public static ScopeDefinition[] DeclaredByTheServer(IScopeManager scopeManager, TokenRequest request)
    {
        var definitions = new List<ScopeDefinition>();
        foreach (var scope in NamedIn(request))
        {
            if (scopeManager.TryGet(scope, out var definition))
                definitions.Add(definition);
        }

        return [.. definitions];
    }

    /// <summary>
    /// Judges the scope <paramref name="context"/>'s request names against what the server declares and what
    /// <paramref name="resources"/> declare, and holds it to the client's registered scopes; on success the
    /// definitions of every scope accepted, a resource's included, are set on the context.
    /// </summary>
    /// <returns>The refusal, or null when every scope named is available to the client.</returns>
    public static OidcError? Judge(
        IScopeManager scopeManager,
        TokenValidationContext context,
        ResourceDefinition[] resources)
    {
        var named = NamedIn(context.Request);
        if (!scopeManager.Validate(
                named,
                resources,
                context.ClientInfo.AllowedScopes,
                out var scopeDefinitions,
                out var errorDescription))
        {
            return new OidcError(ErrorCodes.InvalidScope, errorDescription);
        }

        context.Scope =
        [
            .. scopeDefinitions
                .Concat(
                    from resource in resources
                    from definition in resource.Scopes
                    where named.Contains(definition.Scope, StringComparer.Ordinal)
                    select definition)
                .DistinctBy(definition => definition.Scope, StringComparer.Ordinal),
        ];
        return null;
    }

    /// <summary>
    /// The scope a token carries of <paramref name="granted"/> when its request names <paramref name="named"/>: those
    /// of the granted scopes the request names, or all of them when it names none (RFC 6749 section 6).
    /// </summary>
    /// <remarks>
    /// The request was refused earlier for any name neither the server nor a resource it speaks for declares. One naming
    /// none of the granted scopes narrows to none, which <see cref="GrantNarrowingValidator"/> refuses before a token
    /// is built.
    /// </remarks>
    public static string[] Narrow(string[] granted, string[] named)
        => named is { Length: > 0 }
            ? [.. granted.Intersect(named, StringComparer.Ordinal)]
            : granted;
}
