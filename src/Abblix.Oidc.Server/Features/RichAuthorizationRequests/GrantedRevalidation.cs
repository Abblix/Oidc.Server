// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.Features.RichAuthorizationRequests;

/// <summary>
/// Why a grant's <c>authorization_details</c> will not be issued: what the client is told, and what the
/// operator is told.
/// </summary>
/// <param name="Error">The answer for a client that is waiting for one, deliberately saying nothing
/// specific.</param>
/// <param name="Reason">The validator's own words, for the log.</param>
/// <remarks>
/// Two strings because they have two audiences. A granted-phase rejection is explained to whoever runs the
/// host, so the validator writes for whoever has to act on it and may name a tenant, a ceiling or a
/// configuration key. That is not a sentence a client asking for a token should receive, and no other
/// granted-phase refusal in this library reaches one - the authorization endpoint answers its own with a
/// fixed access_denied.
///
/// One caller sends neither: the CIBA push mode answers its client with the error payload of CIBA Core 1.0
/// section 12, which allows only access_denied, expired_token and transaction_failed, so a refused grant is
/// sent as access_denied and <c>Reason</c> goes to the log.
/// </remarks>
internal readonly record struct GrantRefusal(OidcError Error, string Reason);

/// <summary>
/// Asks the per-type validators whether a grant's <c>authorization_details</c> are still acceptable,
/// without letting them change it.
/// </summary>
/// <remarks>
/// The comparison the out-of-band flows can make on their own is by type, because RFC 9396 section 6.1 defines no
/// standardized way to compare two arbitrary entries and says the definition of the type owns that
/// decision. A host that raises an amount inside an entry of a type the request did ask for therefore
/// passes every type check there is. Only the validator for that type can refuse it.
///
/// Reached from the token endpoint, where the device flow and the CIBA poll and ping modes redeem, and
/// from
/// <see cref="BackChannelAuthentication.AuthenticationNotifiers.PushModeCompletionHandler"/>, which is
/// where the CIBA PUSH mode spends its grant instead - its tokens are minted at completion and posted to
/// the client, so it never travels through the token endpoint at all.
///
/// Deliberately NOT asked at completion for poll and ping. They meet it at redemption, and asking earlier
/// would pre-empt rather than add: a refusal at completion is a denial, and a denied CIBA request reaches
/// its client as <c>access_denied</c> rather than as the code registered for this condition.
///
/// Apply while FORMING a grant, check while SPENDING one. At the authorization endpoint the validators run
/// as part of building the grant, so what they return is the decision and the caller emits it. Here the
/// grant already exists and the end user has already approved it, out of band and possibly days ago, so a
/// validator rewriting it would change what was approved at a point where nobody is watching.
/// </remarks>
internal static class GrantedRevalidation
{
    /// <summary>
    /// Why the grant will not be issued, or <c>null</c> when the per-type validators accept it as stored.
    /// </summary>
    /// <param name="policy">The per-type validator dispatch.</param>
    /// <param name="tenant">The tenant the grant is spent at.</param>
    /// <param name="grant">The grant about to be spent.</param>
    /// <param name="requested">The <c>authorization_details</c> the request carried, which the validators
    /// hold each granted entry to.</param>
    /// <param name="client">The client the grant is being issued to.</param>
    /// <param name="cancellationToken">Cancellation token forwarded to the validators.</param>
    public static async Task<GrantRefusal?> RefuseAsync(
        this IAuthorizationDetailsPolicy policy,
        TenantDefinition tenant,
        AuthorizedGrant grant,
        JsonArray? requested,
        ClientInfo client,
        CancellationToken cancellationToken)
    {
        if (grant.Context.AuthorizationDetails is not { Count: > 0 } granted)
            return null;

        // A COPY, as a normalising validator edits the entry it is handed, and this call is to decide, not to change.
        var asStored = (JsonArray)granted.DeepClone();
        var probe = (JsonArray)granted.DeepClone();

        var result = await policy.ApplyGrantedAsync(tenant, probe, requested, client, cancellationToken);
        if (result.TryGetFailure(out var error))
            return Refusal(error.ErrorDescription);

        // A validator that changes the grant refuses it: edits in place and returned entries are both compared, by
        // structure. JsonNode.DeepEquals would throw on a member repeated inside a nested object.
        var revalidated = result.GetSuccess();
        var stored = JsonSerializer.SerializeToElement(asStored);
        var changed = !JsonElement.DeepEquals(JsonSerializer.SerializeToElement(probe), stored) ||
                      !JsonElement.DeepEquals(JsonSerializer.SerializeToElement(revalidated), stored);

        return changed
            ? Refusal(
                "The per-type validators would change the granted authorization_details, so what is " +
                "stored is not what may be issued.")
            : null;
    }

    /// <summary>
    /// The refusal, with the code RFC 9396 registers for it.
    /// </summary>
    /// <remarks>
    /// RFC 9396 section 14.6 registers <c>invalid_authorization_details</c> with the token endpoint among its
    /// usage locations, and points its Reference at section 5, which is the requirement being enforced here: the
    /// authorization server MUST refuse authorization details not conforming to the respective type
    /// definition. Applying that requirement again when a stored grant is spent is this library's choice
    /// about WHEN, not something the specification asks for - section 6 covers a different case, the
    /// <c>authorization_details</c> token request parameter, and nothing is requested on these flows.
    ///
    /// It is also the only available code that is TRUE on the flows that answer a waiting client - CIBA
    /// Core section 11 defines <c>access_denied</c> as "The end-user denied the authorization request", and here
    /// the end user approved while the deployment refused. The push mode sends its client
    /// <c>access_denied</c> in place of this code, which is why keeping poll and ping on the redemption path
    /// matters: they are the ones that can still be told the truth.
    /// </remarks>
    private static GrantRefusal Refusal(string? reason)
        => new(
            new OidcError(
                ErrorCodes.InvalidAuthorizationDetails,
                "The granted authorization_details are not ones this deployment will issue"),
            reason ?? "The per-type validators refused the granted authorization_details.");
}
