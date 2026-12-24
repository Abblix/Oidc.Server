// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.TokenExchange;

/// <summary>
/// Resolves a wire-level <c>subject_token</c> of a specific RFC 8693 section 3 token type into a
/// portable <see cref="SubjectTokenContext"/>. One resolver per supported token type URI,
/// registered with keyed DI under the URI as key; the
/// <see cref="Endpoints.Token.Grants.TokenExchangeGrantHandler"/> dispatches by reading the
/// request's <c>subject_token_type</c> as the lookup key.
/// </summary>
/// <remarks>
/// The library ships resolvers for <c>urn:ietf:params:oauth:token-type:access_token</c>,
/// <c>:id_token</c>, <c>:jwt</c> (all backed by JWT validation), and <c>:refresh_token</c>
/// (backed by storage lookup). Hosts may register additional resolvers for token types this
/// library does not handle natively, e.g. SAML 2.0 assertions in federated scenarios -- the
/// handler picks them up automatically.
/// <para>
/// Lookup that returns no resolver for the requested key yields
/// <c>invalid_request</c> at the handler level -- the library never silently accepts an
/// unknown subject_token_type.
/// </para>
/// </remarks>
public interface ISubjectTokenResolver
{
    /// <summary>
    /// Parses or looks up the wire-level <paramref name="subjectToken"/> and returns the
    /// portable subject context on success, or an <see cref="OidcError"/> on failure.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="client">The client requesting the exchange, whose security profile the token is held to.</param>
    /// <param name="clients">The clients of the request being served, where the client the token was issued to is
    /// looked up.</param>
    /// <param name="subjectToken">The exact <c>subject_token</c> string from the wire.</param>
    /// <param name="tokenType">The token type URI the token was presented under (RFC 8693 section 3), which
    /// decides the token types the resolver accepts, since one resolver may serve several URIs.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The resolved subject context on success; an OIDC error describing the
    /// rejection reason on failure. The handler answers a rejection with <c>invalid_request</c> per RFC 8693
    /// section 2.2.2, and passes on <c>server_error</c> and <c>temporarily_unavailable</c>, the codes of a resolver
    /// that could not judge the token.</returns>
    Task<Result<SubjectTokenContext, OidcError>> ResolveAsync(
        TenantDefinition tenant,
        ClientInfo client,
        IClientInfoProvider clients,
        string subjectToken,
        Uri tokenType,
        CancellationToken cancellationToken);
}
