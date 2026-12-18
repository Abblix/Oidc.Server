// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UriValidation;
using Abblix.Utils;
using static Abblix.Oidc.Server.Model.ClientRegistrationRequest;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Validates <c>redirect_uris</c> in a registration request per RFC 7591 section 2 and the
/// per-application-type rules of OIDC DCR 1.0 section 2: required when the client uses
/// <c>authorization_code</c>, <c>implicit</c>, or <c>refresh_token</c>; absolute and
/// fragment-free; Web clients use <c>https</c> and not localhost; Native clients use
/// a custom scheme or <c>http</c> with <c>localhost</c>, <c>127.0.0.1</c> or <c>[::1]</c> as the host.
/// </summary>
internal class RedirectUrisValidator : SyncClientRegistrationContextValidator
{
    private static readonly string[] RequiringRedirectUri =
    [
        GrantTypes.AuthorizationCode,
        GrantTypes.Implicit,
        GrantTypes.RefreshToken
    ];

    /// <summary>
    /// Returns an <c>invalid_redirect_uri</c> error on the first non-conforming entry,
    /// or <c>null</c> when every URI passes.
    /// </summary>
    protected override OidcError? Validate(TenantDefinition tenant, ClientRegistrationValidationContext context)
    {
        var request = context.Request;

        // REQUIRED depends on the grant types, VALID is asked of every registered URI. An explicit JSON null counts as
        // none, as the deserializer honours no annotation against it.
        if (request.RedirectUris is not { Length: > 0 }
            && request.GrantTypes.Intersect(RequiringRedirectUri, StringComparer.Ordinal).Any())
        {
            return ErrorFactory.InvalidRedirectUri($"{Parameters.RedirectUris} is required");
        }

        if (request.RedirectUris is { Length: > 0 } redirectUris)
        {
            foreach (var uri in redirectUris)
            {
                if (RefusalOf(uri, request.ApplicationType) is { } refusal)
                    return refusal;
            }
        }

        return null;
    }

    /// <summary>
    /// The refusal of one registered redirect URI of a client of <paramref name="applicationType"/>, or null where it
    /// conforms.
    /// </summary>
    private static OidcError? RefusalOf(Uri? uri, string applicationType)
    {
        if (uri is not { IsAbsoluteUri: true })
            return ErrorFactory.InvalidRedirectUri(
                $"{Parameters.RedirectUris} must contain only absolute URIs");

        if (uri.Fragment.HasValue())
            return ErrorFactory.InvalidRedirectUri($"{Parameters.RedirectUris} must not contain fragment");

        // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 2.3: "The query string component MUST NOT include any
        // parameters defined for use in the authorization response"
        if (RedirectUriQuery.ResponseParameterIn(uri) is { } parameter)
            return ErrorFactory.InvalidRedirectUri(
                $"{Parameters.RedirectUris} must not name the authorization response parameter '{parameter}' " +
                "in its query");

        switch (applicationType)
        {
            // Web Clients using the OAuth Implicit Grant Type MUST only register URLs using the https scheme as redirect_uris
            case ApplicationTypes.Web when !RedirectUriSchemes.IsAllowed(uri, native: false):
                return ErrorFactory.InvalidRedirectUri(
                    $"{Parameters.RedirectUris} must be secure ({Uri.UriSchemeHttps})");

            // Web Clients MUST NOT use localhost as the hostname
            case ApplicationTypes.Web when LoopbackHosts.IsAnyLoopbackHost(uri):
                return ErrorFactory.InvalidRedirectUri(
                    $"{Parameters.RedirectUris} must not use host name {uri.Host}");

            // OpenID Connect Dynamic Client Registration 1.0 section 2 allows localhost, 127.0.0.1 or [::1]; the refusal
            // recommends the IPs, as RFC 8252 section 8.3 advises against localhost.
            case ApplicationTypes.Native when uri.Scheme == Uri.UriSchemeHttp
                                              && !LoopbackHosts.IsNativeLoopbackHost(uri):
                return ErrorFactory.InvalidRedirectUri(
                    $"Native Clients MUST only register http: {Parameters.RedirectUris} with localhost, 127.0.0.1 or [::1] as the host; use 127.0.0.1 or [::1]");

            // OpenID Connect Dynamic Client Registration 1.0 section 2 bars https for native apps; a claimed https URI
            // (RFC 8252 section 7.2) looks like a web client, so the refusal names that registration.
            case ApplicationTypes.Native when uri.Scheme == Uri.UriSchemeHttps:
                return ErrorFactory.InvalidRedirectUri(
                    $"Native Clients MUST only register {Parameters.RedirectUris} using custom URI schemes or "
                    + $"http loopback URLs; register a claimed https redirect URI as '{Parameters.ApplicationType}' "
                    + $"{ApplicationTypes.Web} with '{Parameters.TokenEndpointAuthMethod}' "
                    + $"{ClientAuthenticationMethods.None}");

            // RFC 8252 section 8.4: a private-use scheme without a period is rejected; javascript, data and vbscript have
            // none and would run in this server's origin.
            case ApplicationTypes.Native when !RedirectUriSchemes.IsAllowed(uri, native: true):
                return ErrorFactory.InvalidRedirectUri(
                    $"Native Clients MUST only register {Parameters.RedirectUris} using a private-use URI "
                    + "scheme based on a domain name in reverse order, such as com.example.app (RFC 8252 section 7.1)");

            case ApplicationTypes.Web:
            case ApplicationTypes.Native:
                break;

            // A refusal, not a throw: [AllowedValues] is not enforced on a JSON body, so anybody can reach this arm.
            default:
                return ErrorFactory.InvalidClientMetadata(
                    $"'{Parameters.ApplicationType}' names no application type this server "
                    + $"knows: it must be '{ApplicationTypes.Web}' or '{ApplicationTypes.Native}'");
        }

        return null;
    }
}
