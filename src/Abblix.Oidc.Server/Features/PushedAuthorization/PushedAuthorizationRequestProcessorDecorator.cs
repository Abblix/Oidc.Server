// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Storages;

namespace Abblix.Oidc.Server.Features.PushedAuthorization;

/// <summary>
/// Enforces single-use of a pushed authorization <c>request_uri</c> (RFC 9126 §7.3) by decorating the
/// authorization request processor. Once processing yields a terminal success - an authorization code or
/// token has been minted - the <c>request_uri</c> is removed from storage so it cannot be replayed within
/// its remaining time-to-live. Interactive continuations (login, consent, account selection) leave it in
/// place so the user agent can re-enter the authorization endpoint with the same <c>request_uri</c>. Once the server
/// has stamped the request for a page (<c>AuthorizationRequest.Prompted</c>) - every login or account-creation page
/// the session selection sends it to, and an account selection or consent page the request asks for - each
/// <c>request_uri</c> it comes back with is consumed on its first return, from that page and from every page after
/// it, consent pages included.
/// </summary>
/// <param name="inner">The authorization request processor being decorated.</param>
/// <param name="authorizationRequestStorage">The storage backing pushed authorization requests, from which
/// the consumed <c>request_uri</c> is removed.</param>
public class PushedAuthorizationRequestProcessorDecorator(
    IAuthorizationRequestProcessor inner,
    IAuthorizationRequestStorage authorizationRequestStorage) : IAuthorizationRequestProcessor
{
    /// <summary>
    /// Delegates to the wrapped processor and consumes the <c>request_uri</c> values the request is done with: on a
    /// successful authentication the one it came by, and on any answer the one it came back with from a page the
    /// server stamped the request for (<c>AuthorizationRequest.Prompted</c>).
    /// </summary>
    /// <param name="request">The validated authorization request to process.</param>
    /// <returns>The inner processor's <see cref="AuthorizationResponse"/>, unchanged.</returns>
    public async Task<AuthorizationResponse> ProcessAsync(ValidAuthorizationRequest request)
    {
        var response = await inner.ProcessAsync(request);

        // The URN is not consumed on fetch, so UI steps can re-read it. A request back from a stamped page spends it:
        // the next page gets its own, and this one would let a browser skip signing in.
        if ((response is SuccessfullyAuthenticated || request.Model.Prompted is { Count: > 0 }) &&
            request.RequestUri is { } requestUri &&
            requestUri.OriginalString.StartsWith(RequestUrn.Prefix))
        {
            await authorizationRequestStorage.TryGetAsync(requestUri, shouldRemove: true);
        }

        return response;
    }
}
