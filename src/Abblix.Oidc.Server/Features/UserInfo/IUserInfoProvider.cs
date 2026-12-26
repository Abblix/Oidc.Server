// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Features.UserInfo;

/// <summary>
/// Provides functionality to retrieve user information as JWT claims, supporting both simple and structured claim
/// values.
/// This interface enables the dynamic extraction and packaging of user attributes into JWT claims, accommodating a
/// variety
/// of claim types including those that require complex, structured data beyond traditional scalar values.
/// </summary>
/// <remarks>
/// The users stay the host's: the server keeps no users of its own and asks the same provider for every tenant,
/// handing it the tenant the claims are released at. A host whose tenants keep users apart answers from that tenant's
/// users; a host whose tenants share their users answers alike for every tenant.
/// </remarks>
public interface IUserInfoProvider
{
    /// <summary>
    /// Asynchronously retrieves a set of user claims for an authenticated session, including both simple and
    /// structured claim values as requested by the client application. This method supports the OpenID Connect
    /// specification by allowing for the selective disclosure of user information, catering to the need for complex
    /// data structures within claims.
    /// </summary>
    /// <param name="tenant">
    /// The tenant the claims are released at: the one the request is served at, or the one a backchannel
    /// authentication is completed at when the host completes it outside a request.
    /// </param>
    /// <param name="authSession">
    /// The authentication session containing the user's subject identifier and additional authentication context.
    /// This provides access to authentication-specific claims such as the email used during authentication,
    /// which may differ from the user's primary email stored in the database.
    /// </param>
    /// <param name="requestedClaims">
    /// A collection of names representing the claims requested by a client application.
    /// Implementations should check against this list to return only those claims that are requested and authorized
    /// for release, including both scalar values and structured data as necessary.
    /// </param>
    /// <returns>
    /// A task that resolves to a <see cref="JsonObject" />, encapsulating the user's claims where each entry consists of
    /// a claim name and its value. The value can be a simple scalar value (e.g., a string or number) or a structured
    /// object, allowing for complex data types to be represented. Returns null if no information is available for the
    /// given subject. The use of <see cref="JsonObject" /> facilitates the representation of hierarchical data within
    /// claims,
    /// supporting richer and more detailed user profiles.
    /// </returns>
    /// <remarks>
    /// Implementers should ensure that the disclosure of user information complies with applicable privacy laws and
    /// the principles of data minimization. Sensitive or personal information must only be shared with explicit user
    /// consent and in a secure manner. A claim this provider does not hold is left out of the object it returns;
    /// null is for the user itself: unknown to the host, or one tokens may no longer be issued for, such as a
    /// deleted or a suspended one. It refuses the user everywhere: the user-information endpoint reports the
    /// caller's token invalid, the token endpoint redeems no code and renews or exchanges no token, and the
    /// authorization endpoint returns no token in its response. A code or a refresh token refused this way is not
    /// spent, so a user answered for again goes on with it, while a backchannel request refused when it is completed
    /// in push mode has to be started again. A token already issued stays valid until it expires, unless
    /// <see cref="ITokenRevoker"/> cuts it off.
    /// The provider is not asked about the client's own tokens, issued by the client credentials grant, nor about the
    /// subject of a JWT Bearer assertion, whom its trusted issuer vouches for, unless an ID token is issued for them.
    /// Answering null because one claim could not be released would refuse a request OpenID Connect Core 1.0
    /// section 5.5.1 says must be answered.
    /// Implementations should prioritize authentication session claims (such as authSession.Email) over database values
    /// to preserve the exact authentication context, especially for external provider authentications.
    /// </remarks>
    Task<JsonObject?> GetUserInfoAsync(
        TenantDefinition tenant, AuthSession authSession, IEnumerable<string> requestedClaims);
}
