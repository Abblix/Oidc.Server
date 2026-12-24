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
using Abblix.Oidc.Server.Features.Consents;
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
    /// <param name="request">The request as the consent provider left it.</param>
    /// <param name="userConsents">What the consent provider granted.</param>
    /// <param name="requestedDetails">The authorization details as requested, copied before the consent provider
    /// held the request.</param>
    public async Task<Result<AuthorizationContext, OidcError>> BuildAsync(
        ValidAuthorizationRequest request,
        UserConsents userConsents,
        JsonArray? requestedDetails)
    {
        var model = request.Model;

        // Backstop: a consent provider may only NARROW; each type's validator judges an entry (RFC 9396 section 6.1).
        // The granted set is copied before it runs, as it is handed that set and could alter it.
        ScopeDefinition[] grantedScopes = [..userConsents.Granted.Scopes];
        ResourceDefinition[] grantedResources = [..userConsents.Granted.Resources];

        // A provider that gives no list may have edited the requested entries in place, and those are what it grants.
        // Compared as text: DeepEquals throws on a member repeated inside a nested object.
        var granted = userConsents.Granted.AuthorizationDetails is null &&
                      request.AuthorizationDetails?.ToJsonString() != requestedDetails?.ToJsonString()
            ? userConsents.Granted with { AuthorizationDetails = request.AuthorizationDetails }
            : userConsents.Granted;

        // Handed what was asked for rather than what the provider left behind: the backstop measures the
        // granted set against the request, and the provider it is policing can reach that array.
        JsonArray? enforcedAuthorizationDetails;
        try
        {
            enforcedAuthorizationDetails = await consentConstraintEnforcer.EnforceAsync(
                request with { AuthorizationDetails = requestedDetails },
                granted,
                CancellationToken.None);
        }
        catch (GrantedAuthorizationDetailsRefusedException refused)
        {
            return refused.Refusal;
        }

        // The request passes through only when the provider gave no list, so a backstop cannot restore a narrowed
        // request. Cloned: a JsonNode given two parents throws on serialization.
        var sourceAd = enforcedAuthorizationDetails ?? granted.AuthorizationDetails ?? request.AuthorizationDetails;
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
            // An empty code_challenge, which a request object carries as written, is no challenge, and the code
            // exchange asks for a verifier unless it is null
            CodeChallenge = model.CodeChallenge.HasValue() ? model.CodeChallenge : null,
            CodeChallengeMethod = model.CodeChallengeMethod,
            ProofKeyThumbprint = model.ProofKeyThumbprint,
            AuthorizationDetails = emittedAuthorizationDetails,
        };
    }
}
