// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using static Abblix.Oidc.Server.Model.ClientRegistrationRequest;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Validates the OIDC Core Section 8 <c>subject_type</c> metadata and computes the pairwise sector
/// identifier. When <c>pairwise</c> is requested, a supplied <c>sector_identifier_uri</c> (HTTPS) is
/// dereferenced and every URI the registration is required to have listed there is checked against
/// its contents; otherwise the host is taken from the registered redirect URIs, which must agree on
/// one (OIDC Core Section 8.1). A backchannel client that registered NO redirect URI takes its host
/// instead from the URI CIBA Core 1.0 Section 4 puts in their place - the <c>jwks_uri</c> in poll and
/// ping, the <c>backchannel_client_notification_endpoint</c> in push. Registering both is allowed and
/// they need not agree: the redirect URIs decide, and the backchannel URI is only ever the sector of a
/// client that has none.
/// The resolved host is stored on the context for later persistence.
/// </summary>
/// <param name="logger">Logger used for warnings about sector-identifier mismatches.</param>
/// <param name="secureHttpFetcher">SSRF-protected fetcher for the sector identifier document.</param>
/// <param name="subjectTypeConverter">Tells which subject types the issuer can issue, as its discovery document
/// does.</param>
public partial class SubjectTypeValidator(
    ILogger<SubjectTypeValidator> logger,
    ISecureHttpFetcher secureHttpFetcher,
    ISubjectTypeConverter subjectTypeConverter): IClientRegistrationContextValidator
{
    /// <inheritdoc />
    public async Task<OidcError?> ValidateAsync(TenantDefinition tenant, ClientRegistrationValidationContext context)
    {
        var request = context.Request;
        if (request.SubjectType != SubjectTypes.Pairwise)
            return null;

        // A client registered for pseudonyms the issuer has no key to seal would fail every token request
        if (!subjectTypeConverter.SubjectTypesSupported(tenant).Contains(SubjectTypes.Pairwise))
        {
            return ErrorFactory.InvalidClientMetadata(
                $"{Parameters.SubjectType} {SubjectTypes.Pairwise} is not supported by this issuer");
        }

        var sectorIdentifierUri = request.SectorIdentifierUri;
        if (sectorIdentifierUri != null)
            return await Validate(context, sectorIdentifierUri);

        return Validate(context);
    }

    /// <summary>
    /// Validates pairwise subject type when sector identifier URI is provided.
    /// </summary>
    private async Task<OidcError?> Validate(
        ClientRegistrationValidationContext context,
        Uri sectorIdentifierUri)
    {
        var validationError = ValidateSectorIdentifierUriFormat(sectorIdentifierUri);
        if (validationError != null)
            return validationError;

        // SSRF protection is handled by the SsrfValidatingHttpFetcher decorator
        var contentResult = await secureHttpFetcher.FetchAsync<Uri[]>(sectorIdentifierUri);
        if (contentResult.TryGetFailure(out var contentError))
            return contentError;

        var error = ValidateSectorIdentifierContent(
            sectorIdentifierUri,
            contentResult.GetSuccess(),
            RequiredInSectorDocument(context.Request));

        if (error != null)
            return error;

        context.SectorIdentifier = sectorIdentifierUri.Host;
        return null;
    }

    /// <summary>
    /// Whether a URI can have a sector host taken from it at all.
    /// </summary>
    /// <remarks>
    /// Both halves, because the first one throws without the second: <see cref="Uri.Scheme"/> raises
    /// <see cref="InvalidOperationException"/> on a relative URI rather than returning anything, so a
    /// scheme comparison on its own turns a registration that should be refused into a server fault.
    /// <para>
    /// Nothing upstream can be relied on to have looked. <c>RedirectUrisValidator</c> enters its
    /// absoluteness loop only for the grant types that cannot answer without a redirect URI, so a
    /// CIBA-only registration walks past it with the list untouched; and the entries of a sector
    /// identifier document come from an address the client chose, so they are third-party JSON arriving
    /// at the same expression. <c>[AbsoluteUri]</c> is honoured by the form binder rather than by the
    /// JSON deserializer, so a registration body carries a relative value through intact.
    /// </para>
    /// </remarks>
    private static bool IsHttpsUri(Uri uri) => uri.IsAbsoluteUri && uri.Scheme == Uri.UriSchemeHttps;

    /// <summary>
    /// Validates that sector identifier URI has correct format (absolute URI with HTTPS scheme).
    /// </summary>
    private static OidcError? ValidateSectorIdentifierUriFormat(Uri sectorIdentifierUri)
    {
        if (!sectorIdentifierUri.IsAbsoluteUri)
        {
            return ErrorFactory.InvalidClientMetadata(
                $"{Parameters.SectorIdentifierUri} must be absolute URI");
        }

        if (sectorIdentifierUri.Scheme != Uri.UriSchemeHttps)
        {
            return ErrorFactory.InvalidClientMetadata(
                $"{Parameters.SectorIdentifierUri} must have {Uri.UriSchemeHttps} scheme");
        }

        return null;
    }

    /// <summary>
    /// The URIs this registration must have listed in its sector identifier document.
    /// </summary>
    /// <remarks>
    /// OIDC Core Section 8.1 puts the redirect URIs there. CIBA Core 1.0 Section 4 adds two more and
    /// says which one by delivery mode: "In CIBA Poll and Ping modes the jwks_uri is used in place of
    /// the redirect_uri. In CIBA Push mode the backchannel_client_notification_endpoint is used in
    /// place of the redirect_uri", and the sector document "can contain jwks_uris and
    /// backchannel_client_notification_endpoints as well as redirect_uri".
    /// <para>
    /// Each entry is conditional on the mode that names it, so a registration with no delivery mode
    /// contributes exactly what it did before this existed. A URI the client did not register
    /// contributes nothing - the subset check asks whether what was REGISTERED appears in the
    /// document, so an absent value has nothing to be missing.
    /// </para>
    /// </remarks>
    private static IEnumerable<Uri> RequiredInSectorDocument(ClientRegistrationRequest request)
    {
        // Registering no redirect URIs leaves nothing to check against the sector document, hence empty, not null.
        foreach (var redirectUri in request.RedirectUris ?? [])
            yield return redirectUri;

        switch (request.BackChannelTokenDeliveryMode)
        {
            case BackchannelTokenDeliveryModes.Push
                when request.BackChannelClientNotificationEndpoint is {} notificationEndpoint:
                yield return notificationEndpoint;
                break;

            case BackchannelTokenDeliveryModes.Poll or BackchannelTokenDeliveryModes.Ping
                when request.JwksUri is {} jwksUri:
                yield return jwksUri;
                break;
        }
    }

    /// <summary>
    /// Validates the content fetched from sector identifier URI.
    /// </summary>
    private OidcError? ValidateSectorIdentifierContent(
        Uri sectorIdentifierUri,
        Uri[] sectorIdentifierContent,
        IEnumerable<Uri> requiredUris)
    {
        if (sectorIdentifierContent.Any(uri => !IsHttpsUri(uri)))
        {
            return ErrorFactory.InvalidClientMetadata(
                "Every URI in the sector identifier document must be an absolute https URI");
        }

        // OpenID Connect Registration section 5: registered URIs must be in the sector document, not the reverse, as
        // clients share it; the reverse would let a client claim a sector it does not belong to.
        var missingUris = requiredUris.Except(sectorIdentifierContent).ToArray();
        if (missingUris.Length > 0)
        {
            LogSectorIdentifierMissingUris(sectorIdentifierUri, Sanitized.Values(missingUris));

            // The missing values are named individually. A message saying "redirect URIs" to a client
            // whose notification endpoint was the omission sends its author to the wrong metadata.
            return ErrorFactory.InvalidClientMetadata(
                $"These registered URIs are not listed in the document fetched from the "
                + $"{Parameters.SectorIdentifierUri}: {string.Join(", ", (object[])missingUris)}");
        }

        return null;
    }

    /// <summary>
    /// Validates pairwise subject type when no sector identifier URI is provided.
    /// </summary>
    private static OidcError? Validate(ClientRegistrationValidationContext context)
    {
        var redirectUris = context.Request.RedirectUris;
        if (redirectUris is { Length: > 0 })
            return ValidateFromRedirectUris(context, redirectUris);

        // CIBA Core 1.0 section 4: with no redirect URI, the sector host comes from the jwks_uri (poll, ping) or the
        // notification endpoint (push).
        var sectorUri = SectorUriForDeliveryMode(context.Request);
        if (sectorUri == null)
        {
            return ErrorFactory.InvalidClientMetadata(
                "The client specified pairwise subject type without a sector identifier URI, so the host "
                + "is taken from a registered URI: a redirect URI, or for a backchannel client the "
                + "jwks_uri in poll and ping modes and the backchannel_client_notification_endpoint in "
                + "push mode. None of these was registered");
        }

        // JSON ignores [AbsoluteUri], and a relative URI throws from Scheme or Host. For poll and ping nothing else
        // requires https of the jwks_uri the sector comes from.
        if (!IsHttpsUri(sectorUri))
        {
            return ErrorFactory.InvalidClientMetadata(
                "The URI a pairwise sector identifier is taken from must be an absolute https URI");
        }

        context.SectorIdentifier = sectorUri.Host;
        return null;
    }

    /// <summary>
    /// The URI whose host is the sector for a backchannel client that registered no redirect URI,
    /// or <c>null</c> when the registration names none.
    /// </summary>
    /// <remarks>
    /// A registration with no delivery mode yields null here and is refused, which is what this method
    /// did before it could answer anything else. The absent-mode arm returns null rather than throwing
    /// because an absent mode is a valid non-backchannel registration, not an unhandled case.
    /// </remarks>
    private static Uri? SectorUriForDeliveryMode(ClientRegistrationRequest request)
        => request.BackChannelTokenDeliveryMode switch
        {
            BackchannelTokenDeliveryModes.Push => request.BackChannelClientNotificationEndpoint,

            // Ping registers a notification endpoint too, and its sector is still the jwks_uri: Section 4
            // groups ping with poll for this, and only push with the notification endpoint.
            BackchannelTokenDeliveryModes.Poll or BackchannelTokenDeliveryModes.Ping => request.JwksUri,

            _ => null,
        };

    /// <summary>
    /// Takes the sector from the registered redirect URIs, which must be https and share one host.
    /// </summary>
    private static OidcError? ValidateFromRedirectUris(
        ClientRegistrationValidationContext context,
        Uri[] redirectUris)
    {
        if (redirectUris.Any(uri => !IsHttpsUri(uri)))
        {
            return ErrorFactory.InvalidClientMetadata(
                "Every redirect URI must be an absolute https URI to take a sector host from");
        }

        var hosts = redirectUris.Select(uri => uri.Host).Distinct().ToArray();
        if (hosts.Length > 1)
        {
            // OpenID Connect Core 1.0 section 8.1: what is missing is sector_identifier_uri, not the redirect URIs, hence
            // invalid_client_metadata.
            return ErrorFactory.InvalidClientMetadata(
                "The client specified pairwise subject type, but provides several redirect URIs with different hosts");
        }

        context.SectorIdentifier = hosts[0];
        return null;
    }
}
