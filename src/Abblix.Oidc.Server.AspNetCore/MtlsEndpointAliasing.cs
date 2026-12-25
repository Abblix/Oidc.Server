// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.AspNetCore;

/// <summary>
/// Adds the mutual-TLS aliases (RFC 8705 section 5) of the endpoints to a discovery document. Both transport adapters
/// build the document through it.
/// </summary>
internal static class MtlsEndpointAliasing
{
    /// <summary>
    /// Adds the mutual-TLS aliases of the endpoints a client authenticating with its certificate calls: the alias
    /// <paramref name="discovery"/> names, or else the endpoint rebased onto its mutual-TLS base address.
    /// </summary>
    /// <param name="document">The document naming the ordinary endpoints.</param>
    /// <param name="discovery">Where the mutual-TLS aliases are configured.</param>
    /// <returns>The document with the alias block, or unchanged when no mutual-TLS address is configured.</returns>
    public static ConfigurationResponse WithMtlsAliases(ConfigurationResponse document, DiscoveryOptions discovery)
    {
        var named = discovery.MtlsEndpointAliases;
        var baseUri = discovery.MtlsBaseUri;
        if (named is null && baseUri is null)
            return document;

        return document with
        {
            MtlsEndpointAliases = new MtlsAliases
            {
                TokenEndpoint = named?.TokenEndpoint ?? Rebase(document.TokenEndpoint, baseUri),
                RevocationEndpoint = named?.RevocationEndpoint ?? Rebase(document.RevocationEndpoint, baseUri),
                IntrospectionEndpoint = named?.IntrospectionEndpoint
                    ?? Rebase(document.IntrospectionEndpoint, baseUri),
                UserInfoEndpoint = named?.UserInfoEndpoint ?? Rebase(document.UserInfoEndpoint, baseUri),
                PushedAuthorizationRequestEndpoint = named?.PushedAuthorizationRequestEndpoint
                    ?? Rebase(document.PushedAuthorizationRequestEndpoint, baseUri),
                BackChannelAuthenticationEndpoint = named?.BackChannelAuthenticationEndpoint
                    ?? Rebase(document.BackChannelAuthenticationEndpoint, baseUri),
                DeviceAuthorizationEndpoint = named?.DeviceAuthorizationEndpoint
                    ?? Rebase(document.DeviceAuthorizationEndpoint, baseUri),
            },
        };
    }

    /// <summary>
    /// Moves an endpoint onto a different base address, keeping its path after the base's own.
    /// </summary>
    /// <param name="endpoint">The endpoint to move.</param>
    /// <param name="baseUri">The scheme, host, port and optional base path to move it onto.</param>
    /// <returns>The moved endpoint, or the endpoint itself when there is no base address.</returns>
    private static Uri? Rebase(Uri? endpoint, Uri? baseUri)
    {
        if (endpoint is null || baseUri is null)
            return endpoint;

        return new System.UriBuilder(baseUri)
        {
            Path = $"{baseUri.AbsolutePath.TrimEnd('/')}/{endpoint.AbsolutePath.TrimStart('/')}",
        }.Uri;
    }
}
