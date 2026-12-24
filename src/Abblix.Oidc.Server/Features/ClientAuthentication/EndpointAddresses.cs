// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Features.ClientAuthentication;

/// <summary>
/// The URL of one of the server's endpoints in each way a client allowed it as its assertion's audience may write it.
/// </summary>
/// <remarks>
/// Every spelling is compared as written: the path the transport serves the endpoint at on the issuer identifier's
/// scheme, host and port normalized as a URI authority is, and on them as the issuer identifier writes them, a default
/// port or a host's case included. The mutual-TLS alias is the same path on the address discovery publishes the token
/// endpoint's alias at, which a client doing mutual TLS "MUST use ... in preference to the endpoint URL of the same
/// name at the top level of metadata" (RFC 8705 section 5): to that client the alias is the endpoint URL.
/// </remarks>
internal static class EndpointAddresses
{
    /// <summary>
    /// The spellings of <paramref name="endpoint"/> an assertion may name as its audience, or none where no transport
    /// resolves the path - a host running the core alone - or the endpoint is not mapped.
    /// </summary>
    /// <remarks>
    /// The resolver is read through a scope of its own, because it is scoped while its callers are singletons; it reads
    /// the current request through the HTTP context accessor rather than through that scope.
    /// </remarks>
    /// <param name="serviceProvider">Resolves where the transport serves the endpoint.</param>
    /// <param name="endpoint">The endpoint whose URL is spelled.</param>
    /// <param name="issuer">The issuer identifier the spellings are built on.</param>
    /// <param name="discovery">Where the mutual-TLS aliases discovery publishes are configured.</param>
    public static string[] AcceptedSpellings(
        IServiceProvider serviceProvider, OidcEndpoints endpoint, string issuer, DiscoveryOptions discovery)
    {
        using var scope = serviceProvider.CreateScope();
        if (scope.ServiceProvider.GetService<IOidcEndpointResolver>()?.Resolve(endpoint) is not { } resolved)
            return [];

        var onTheIssuer = Spellings(AuthorityAsWritten(issuer) + resolved.AbsolutePath);
        return discovery switch
        {
            { MtlsEndpointAliases.TokenEndpoint: { } alias } when endpoint == OidcEndpoints.Token
                => [..onTheIssuer, ..Spellings(alias.OriginalString)],
            { MtlsBaseUri: { } mtlsBaseUri }
                =>
                [
                    ..onTheIssuer,
                    ..Spellings(mtlsBaseUri.OriginalString.TrimEnd('/') + resolved.AbsolutePath),
                    AsPublished(mtlsBaseUri, resolved),
                ],
            _ => onTheIssuer,
        };
    }

    /// <summary>
    /// The alias of <paramref name="resolved"/> on <paramref name="mtlsBaseUri"/> as the Minimal API discovery document
    /// writes it, a default port included.
    /// </summary>
    private static string AsPublished(Uri mtlsBaseUri, Uri resolved)
        => new System.UriBuilder(mtlsBaseUri) { Path = mtlsBaseUri.AbsolutePath.TrimEnd('/') + resolved.AbsolutePath }
            .Uri.OriginalString;

    /// <summary>
    /// <paramref name="written"/> normalized and as written.
    /// </summary>
    private static string[] Spellings(string written) => [new Uri(written).AbsoluteUri, written];

    /// <summary>
    /// The scheme, host and port of <paramref name="authority"/> exactly as it writes them, without its path, which
    /// the resolved endpoint path already carries for a server under one.
    /// </summary>
    private static string AuthorityAsWritten(string authority)
    {
        var hostStart = authority.IndexOf(Uri.SchemeDelimiter, StringComparison.Ordinal) + Uri.SchemeDelimiter.Length;
        var pathStart = authority.IndexOf('/', hostStart);
        return pathStart < 0 ? authority : authority[..pathStart];
    }
}
