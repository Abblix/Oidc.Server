// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Builds the context an authorization request's codes and tokens carry, from what the end user granted and as
/// the consent backstop leaves it.
/// </summary>
/// <param name="consentConstraintEnforcer">Holds the granted set to the request.</param>
internal sealed class AuthorizationContextBuilder(IConsentConstraintEnforcer consentConstraintEnforcer)
{
    /// <summary>
    /// Builds the context the issued codes and tokens carry, from what the end user granted, or the refusal
    /// the consent backstop answers with.
    /// </summary>
    public async Task<Result<AuthorizationContext, OidcError>> BuildAsync(
        TenantDefinition tenant,
        ValidAuthorizationRequest request,
        UserConsents userConsents,
        JsonArray? requestedDetails)
    {
        var model = request.Model;

        // Backstop: a consent provider may only NARROW; each type's validator judges an entry (RFC 9396 section 6.1).
        // The granted set is copied before it runs, as it is handed that set and could alter it.
        ScopeDefinition[] grantedScopes = [..userConsents.Granted.Scopes];
        ResourceDefinition[] grantedResources = [..userConsents.Granted.Resources];

        // Handed what was asked for rather than what the provider left behind: the backstop measures the
        // granted set against the request, and the provider it is policing can reach that array.
        var enforcement = await consentConstraintEnforcer.EnforceAsync(
            tenant,
            request with { AuthorizationDetails = requestedDetails },
            userConsents.Granted,
            CancellationToken.None);

        if (!enforcement.TryGetSuccess(out var enforcedAuthorizationDetails))
            return enforcement.GetFailure();

        // The request passes through only when the provider gave no list, so a backstop cannot restore a narrowed
        // request. Cloned: a JsonNode given two parents throws on serialisation.
        var sourceAd = userConsents.Granted.AuthorizationDetails is null
            ? requestedDetails
            : enforcedAuthorizationDetails;
        var emittedAuthorizationDetails = sourceAd is { Count: > 0 }
            ? (JsonArray?)sourceAd.DeepClone()
            : null;

        return new AuthorizationContext(
            request.ClientInfo.ClientId,
            grantedScopes,
            grantedResources,
            model.Claims)
        {
            RedirectUri = model.RedirectUri,
            Nonce = model.Nonce,
            // An empty code_challenge, which a request object carries as written, is no challenge: PkceValidator
            // treats it as absent, and so does the code exchange
            CodeChallenge = model.CodeChallenge.HasValue() ? model.CodeChallenge : null,
            CodeChallengeMethod = model.CodeChallengeMethod,
            ProofKeyThumbprint = model.ProofKeyThumbprint,
            AuthorizationDetails = emittedAuthorizationDetails,
            ClientNamedNoScope = model.ClientNamedNoScope,
            ClientNamedNoRedirectUri = model.ClientNamedNoRedirectUri,
        };
    }

}
