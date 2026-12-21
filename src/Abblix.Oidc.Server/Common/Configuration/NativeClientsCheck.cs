// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UriValidation;

namespace Abblix.Oidc.Server.Common.Configuration;

/// <summary>
/// Refuses a tenant declaring a native app that RFC 8252, OAuth 2.0 for Native Apps, has an authorization server
/// refuse: one redirecting to a private-use scheme without a period or to http off the loopback host, one allowed a
/// response type carrying no code (section 8.2), or one authenticating at the token endpoint with any credential.
/// </summary>
/// <remarks>
/// A native app turning PKCE off is not refused here: the authorization endpoint holds it to PKCE whatever it states
/// (<see cref="ClientInfo.EffectivePkceRequired"/>).
/// </remarks>
internal sealed class NativeClientsCheck : ITenantsCheck
{
    /// <inheritdoc />
    public IEnumerable<TenantRefusal> Check(IReadOnlyCollection<TenantDefinition> tenants, OidcOptions options)
        => TenantRefusal.EachOf(
            tenants,
            tenant => tenant.Clients.Where(client => client.ApplicationType == ApplicationTypes.Native).SelectMany(Failures));

    private static IEnumerable<string> Failures(ClientInfo client)
    {
        var redirects = client.RedirectUris
            .Select(uri => (Member: nameof(ClientInfo.RedirectUris), Uri: uri))
            .Concat(client.PostLogoutRedirectUris
                .Select(uri => (Member: nameof(ClientInfo.PostLogoutRedirectUris), Uri: uri)));

        // RFC 8252 sections 7.3 and 8.4: reject a private-use scheme without a period; loopback redirects use http.
        // Other URI faults are RedirectUrisCheck's to refuse, for every client.
        foreach (var (member, uri) in redirects)
        {
            if (!RedirectUrisCheck.Refuses(uri) && !RedirectUriSchemes.IsAllowed(uri, native: true))
            {
                yield return $"The native client '{client.ClientId}' has the {member} " +
                             $"'{RedirectUrisCheck.Shown(uri)}': a native app redirects to a private-use scheme " +
                             $"based on a domain name in reverse order, such as " +
                             $"com.example.app (RFC 8252 section 7.1), to https, or to http on a loopback host.";
            }
        }

        foreach (var responseType in client.EffectiveResponseTypes.Where(responseType => !responseType.ServesNativeApps()))
        {
            yield return $"The native client '{client.ClientId}' is allowed the response type " +
                         $"'{string.Join(' ', responseType)}': a native app uses a response type carrying a code, " +
                         $"which PKCE protects, and gets its access token at the token endpoint, so not one carrying " +
                         $"token (RFC 8252 section 8.2, RFC 9700 section 2.1.2).";
        }

        // RFC 8252 section 8.4 and Appendix A: a native app declared in tenant settings serves every installation, so
        // it is public; per-installation credentials come through registration or the client store.
        if (client.ClientType != ClientType.Public)
        {
            yield return $"The native client '{client.ClientId}' authenticates with " +
                         $"'{client.TokenEndpointAuthMethod}': a native app declared once in the tenant settings " +
                         $"serves every installation and is a public client (RFC 8252 section 8.4), so set " +
                         $"{nameof(ClientInfo.TokenEndpointAuthMethod)} to '{ClientAuthenticationMethods.None}'; " +
                         $"credentials of each installation go through dynamic registration or the host's " +
                         $"{nameof(ITenantClientRegistrationStore)}.";
        }
    }
}
