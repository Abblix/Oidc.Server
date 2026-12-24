// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.RichAuthorizationRequests;

/// <summary>
/// Single request-time entry point for the RFC 9396 authorization_details policy: per-client
/// allowlist (§10) plus per-type composite dispatch (§5). Endpoint-side adapters delegate
/// here so /authorize, /par, CIBA and device-flow share one policy source.
/// </summary>
/// <remarks>
/// Registered unconditionally by <see cref="ServiceCollectionExtensions.AddRichAuthorizationRequests"/>
/// so the server boots cleanly with zero <see cref="IAuthorizationDetailValidator"/>
/// implementations registered. Per RFC 9396 §5 (the AS MUST refuse unknown types), an empty
/// registry rejects every RAR-bearing request - this is conformance-mandatory, not a
/// configurable policy.
/// </remarks>
public interface IAuthorizationDetailsPolicy
{
    /// <summary>
    /// Full RFC 9396 §5 + §10 request-time validation entry point. Takes the raw
    /// authorization_details array as it landed on the wire, applies the per-client
    /// allowlist, dispatches each typed entry to its keyed
    /// <see cref="IAuthorizationDetailValidator"/>, and returns the validated raw array
    /// for the pipeline to forward.
    /// </summary>
    /// <remarks>
    /// The returned <see cref="JsonArray"/> reflects the post-validation set: when per-type
    /// validators leave their inputs untouched it is byte-equivalent to the input, but when
    /// a validator narrows / extends per RFC 9396 §7.1 (e.g. a consent-UI slider, an AS-policy
    /// cap, or canonicalisation), the mutation surfaces here and the pipeline forwards the
    /// post-validation shape into <c>AuthorizationContext</c> - token emission reflects what
    /// was actually granted, not the original request.
    /// </remarks>
    /// <param name="raw">The raw <c>authorization_details</c> array off the wire, or
    /// <c>null</c> / empty when the request did not carry one.</param>
    /// <param name="client">The authenticated client; <see cref="ClientInfo.AuthorizationDetailsTypes"/>
    /// drives the allowlist branch.</param>
    /// <param name="token">Cancellation token forwarded to per-type validators.</param>
    /// <returns>
    /// On success - the raw <see cref="JsonArray"/> that survived validation (or <c>null</c>
    /// when the input was null / empty / contained no typed entries - there is nothing to
    /// forward in that case). On failure - a fully-formed <see cref="OidcError"/> with
    /// <c>error = invalid_authorization_details</c> (RFC 9396 §5) and the rejection
    /// description; the endpoint adapter forwards it as-is when its error type is
    /// <see cref="OidcError"/>, or re-wraps the description otherwise.
    /// </returns>
    Task<Result<JsonArray?, OidcError>> ApplyAsync(
        JsonArray? raw,
        ClientInfo client,
        CancellationToken token);

    /// <summary>
    /// The same validation applied to a set the consent decision produced rather than one a client
    /// sent, dispatching each entry to
    /// <see cref="IAuthorizationDetailValidator.ValidateGrantedAsync(Abblix.Jwt.AuthorizationDetail, IReadOnlyList{Abblix.Jwt.AuthorizationDetail}, ClientInfo, CancellationToken)"/>
    /// with no requested entries. Defaults to
    /// <see cref="ApplyAsync"/>.
    /// </summary>
    /// <remarks>
    /// Everything outside the per-type question is phase-independent and still applies: the entries
    /// must be JSON objects, their types must be known, and the per-client allowlist still binds.
    /// Only the question put to the per-type validator differs, because RFC 9396 section 7.1 lets the server
    /// add values during consent that section 5 obliges it to refuse from a client.
    /// <para>
    /// A decorator around this interface MUST forward this member too. The default sends it to
    /// <see cref="ApplyAsync"/>, so a decorator that implements only that one turns the granted phase
    /// back into the request phase for everything it wraps - silently, since the call still succeeds
    /// and the pipeline still runs. The same holds for a mock: a strict one refuses the call, and a
    /// loose one answers with a null task result the caller then dereferences.
    /// </para>
    /// </remarks>
    /// <param name="granted">The <c>authorization_details</c> the consent decision granted.</param>
    /// <param name="client">The client the grant is being issued to.</param>
    /// <param name="token">Cancellation token forwarded to per-type validators.</param>
    /// <returns>The same shape as <see cref="ApplyAsync"/>: the post-validation array on success, or
    /// an <see cref="OidcError"/> naming the entry that was refused.</returns>
    Task<Result<JsonArray?, OidcError>> ApplyGrantedAsync(
        JsonArray? granted,
        ClientInfo client,
        CancellationToken token)
        => ApplyAsync(granted, client, token);

    /// <summary>
    /// The granted set validated against the entries the request carried, each per-type validator being handed
    /// those of its own type. Defaults to
    /// <see cref="ApplyGrantedAsync(JsonArray, ClientInfo, CancellationToken)"/>.
    /// </summary>
    /// <remarks>
    /// This is the member the server calls. A decorator around this interface MUST forward it as well: the
    /// default drops <paramref name="requested"/>, and the per-type validators then have nothing to hold the
    /// granted entries to.
    /// </remarks>
    /// <param name="granted">The <c>authorization_details</c> the consent decision granted.</param>
    /// <param name="requested">The <c>authorization_details</c> the request carried, which each per-type
    /// validator is handed, filtered to its own type, to hold the granted entry to.</param>
    /// <param name="client">The client the grant is being issued to.</param>
    /// <param name="token">Cancellation token forwarded to per-type validators.</param>
    /// <returns>The same shape as <see cref="ApplyAsync"/>: the post-validation array on success, or
    /// an <see cref="OidcError"/> naming the entry that was refused.</returns>
    Task<Result<JsonArray?, OidcError>> ApplyGrantedAsync(
        JsonArray? granted,
        JsonArray? requested,
        ClientInfo client,
        CancellationToken token)
        => ApplyGrantedAsync(granted, client, token);
}
