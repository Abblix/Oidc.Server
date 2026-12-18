// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Default <see cref="IConsentConstraintEnforcer"/>. Asserts <c>granted ⊆ requested</c> for scopes,
/// resources (including their nested scopes) and RFC 9396 <c>authorization_details</c> types, throwing
/// when the consent provider returned one outside the request, and answers with access_denied when a
/// per-type validator refuses a granted entry held to the requested ones.
/// </summary>
/// <param name="logger">Records a granted entry a per-type validator found wider than the request.</param>
/// <param name="authorizationDetailsPolicy">Re-runs granted <c>authorization_details</c> through the
/// per-type validators and per-client allowlist; the per-type validator owns the "is B a narrowing
/// of A" decision for intra-entry content (RFC 9396 section 6.1 has no universal comparator).</param>
public partial class ConsentConstraintEnforcer(
    ILogger<ConsentConstraintEnforcer> logger,
    IAuthorizationDetailsPolicy authorizationDetailsPolicy) : IConsentConstraintEnforcer
{
    /// <inheritdoc />
    public async Task<Result<JsonArray, OidcError>> EnforceAsync(
        TenantDefinition tenant,
        ValidAuthorizationRequest request,
        ConsentDefinition granted,
        CancellationToken cancellationToken)
    {
        EnforceScopes(request, granted);
        EnforceResources(request, granted);
        return await EnforceAuthorizationDetailsAsync(tenant, request, granted, cancellationToken);
    }

    private static void EnforceScopes(ValidAuthorizationRequest request, ConsentDefinition granted)
    {
        var requested = request.Scope.Select(s => s.Scope).ToHashSet(StringComparer.Ordinal);

        var escaped = granted.Scopes
            .Select(s => s.Scope)
            .Where(scope => !requested.Contains(scope))
            .ToArray();

        if (escaped.Length > 0)
            throw Violation(nameof(IUserConsentsProvider), "scopes", escaped);
    }

    private static void EnforceResources(ValidAuthorizationRequest request, ConsentDefinition granted)
    {
        // Duplicate resource entries are merged, so a malformed request cannot crash the guard.
        var requested = new Dictionary<Uri, HashSet<string>>();
        foreach (var resource in request.Resources)
        {
            if (!requested.TryGetValue(resource.Resource, out var scopes))
                requested[resource.Resource] = scopes = new HashSet<string>(StringComparer.Ordinal);

            foreach (var scope in resource.Scopes)
                scopes.Add(scope.Scope);
        }

        foreach (var grantedResource in granted.Resources)
        {
            if (!requested.TryGetValue(grantedResource.Resource, out var requestedScopes))
                throw Violation(nameof(IUserConsentsProvider), "resources", [grantedResource.Resource.OriginalString]);

            // RFC 8707: a resource indicator scopes down. The granted resource's nested scopes must
            // not exceed what was requested for that same resource.
            var escapedScopes = grantedResource.Scopes
                .Select(s => s.Scope)
                .Where(scope => !requestedScopes.Contains(scope))
                .ToArray();

            if (escapedScopes.Length > 0)
                throw Violation(nameof(IUserConsentsProvider), $"scopes for resource '{grantedResource.Resource}'", escapedScopes);
        }
    }

    private async Task<Result<JsonArray, OidcError>> EnforceAuthorizationDetailsAsync(
        TenantDefinition tenant,
        ValidAuthorizationRequest request,
        ConsentDefinition granted,
        CancellationToken cancellationToken)
    {
        if (granted.AuthorizationDetails is not { Count: > 0 } grantedAuthorizationDetails)
            return new JsonArray();

        // Every granted type must have been requested: the client allowlist alone would let a consent decision add a
        // type the client is allowed but did not ask for.
        var requestedTypes = AuthorizationDetailTypes.NamedBy(request.AuthorizationDetails);

        var grantedTypes = RefuseTypesOutside(
            requestedTypes, grantedAuthorizationDetails, nameof(IUserConsentsProvider));

        // Narrowing within an entry has no universal comparator (RFC 9396 section 6.1), so each type's validator
        // decides; its refusal reads as access_denied, as for an edited consent form, not as a server error.
        var revalidation = await authorizationDetailsPolicy.ApplyGrantedAsync(
            tenant,
            grantedAuthorizationDetails, request.AuthorizationDetails, request.ClientInfo, cancellationToken);

        if (!revalidation.TryGetSuccess(out var revalidated))
        {
            LogGrantedAuthorizationDetailsRefused(
                request.ClientInfo.ClientId, revalidation.GetFailure().ErrorDescription);

            return new OidcError(
                ErrorCodes.AccessDenied,
                "The granted authorization_details were refused");
        }

        // An empty granted set already answered access_denied, so empty here means the validators removed every entry;
        // returning the granted set would restore it.
        if (revalidated.Count == 0)
        {
            throw new InvalidOperationException(
                "The per-type re-validation of the granted authorization_details returned an empty set, " +
                "so every entry was removed and there is no set left to issue a grant for.");
        }

        // The validators' answer is the decision, so it is returned; types are rechecked against the GRANTED ones, as
        // a validator may return an entry of another type.
        RefuseTypesOutside(grantedTypes, revalidated, nameof(IAuthorizationDetailsPolicy));
        return revalidated;

        static HashSet<string> RefuseTypesOutside(HashSet<string> allowed, JsonArray details, string culprit)
        {
            // ToTypedArray drops non-objects, so a shorter result is an entry this guard cannot read.
            if (details.ToTypedArray() is not { } typed || typed.Length != details.Count)
                throw Violation(culprit, "authorization_details entries", ["an entry that is not a JSON object"]);

            // RFC 9396 section 2 makes type REQUIRED; a missing one is refused on its own, not folded into a stand-in
            // string a client could request as its type.
            if (Array.Exists(typed, detail => detail.Type is null))
                throw Violation(culprit, "authorization_details entries", ["an entry carrying no type"]);

            var escapedTypes = typed
                .Select(detail => detail.Type!)
                .Where(type => !allowed.Contains(type))
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            if (escapedTypes.Length > 0)
                throw Violation(culprit, "authorization_details types", escapedTypes);

            return typed.Select(detail => detail.Type!).ToHashSet(StringComparer.Ordinal);
        }
    }

    /// <summary>
    /// The refusal, naming the component whose output failed it.
    /// </summary>
    /// <remarks>
    /// The culprit is a parameter because this exception is the entire diagnostic an operator receives:
    /// it surfaces as a server error with no other trace, and the consent decision and the per-type
    /// validators are different components owned by different code. Blaming one for the other's output
    /// sends whoever reads it to audit the wrong file.
    /// </remarks>
    private static InvalidOperationException Violation(string culprit, string category, string[] escaped) =>
        new($"The {culprit} produced {category} the request did not authorize: " +
            $"{string.Join(", ", escaped)}. What reaches the grant must stay inside what the request " +
            "carried and the end-user granted (granted ⊆ requested); a broader set would let the " +
            "end-user, or whoever tampered with the decision on the way here, escalate the grant.");
}
