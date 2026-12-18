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
/// identifier. A pairwise client is given an end user's identifier only through a URI within its sector, or through a
/// key it publishes there, so what the client registers has to show that sector as its own.
/// </summary>
/// <remarks>
/// The sector is the host of the URIs the identifiers are delivered through: the redirect URIs, and the URI CIBA Core
/// 1.0 Section 4 puts in their place for the delivery mode - the <c>jwks_uri</c> in poll and ping, the
/// <c>backchannel_client_notification_endpoint</c> in push. They all lie on one host (OIDC Core Section 8.1), or a
/// supplied <c>sector_identifier_uri</c> (HTTPS) is dereferenced and lists them all, and the document's host is the
/// sector. The rules of which URIs and keys prove it are <see cref="PairwiseSectors"/>'s. The resolved host is stored
/// on the context for later persistence.
/// </remarks>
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

        // Before the sector document is fetched: the document names the sector and the key shows the client belongs to it
        var metadata = PairwiseSectors.Metadata.From(request);
        if (PairwiseSectors.WhyKeyUnproven(metadata) is { } unproven)
            return ErrorFactory.InvalidClientMetadata(unproven);

        var sectorResult = request.SectorIdentifierUri is { } sectorIdentifierUri
            ? await SectorOfDocument(sectorIdentifierUri, metadata)
            : SectorOfUris(metadata);

        if (sectorResult.TryGetFailure(out var error))
            return error;

        var sector = sectorResult.GetSuccess();
        if (PairwiseSectors.WhyOutside(metadata, sector) is { } outside)
            return ErrorFactory.InvalidClientMetadata(outside);

        context.SectorIdentifier = sector;
        return null;
    }

    /// <summary>
    /// The host of a sector identifier document that lists every URI the registration is delivered through.
    /// </summary>
    private async Task<Result<string, OidcError>> SectorOfDocument(
        Uri sectorIdentifierUri,
        PairwiseSectors.Metadata metadata)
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
            PairwiseSectors.DocumentedUris(metadata));

        if (error != null)
            return error;

        return sectorIdentifierUri.Host;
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
    /// The host every URI the registration is delivered through lies on, which is the sector when there is no document.
    /// </summary>
    private static Result<string, OidcError> SectorOfUris(PairwiseSectors.Metadata metadata)
    {
        var uris = PairwiseSectors.DocumentedUris(metadata).ToArray();
        if (uris.Length == 0)
        {
            return ErrorFactory.InvalidClientMetadata(
                "The client specified pairwise subject type without a sector identifier URI, so the host "
                + "is taken from a registered URI: a redirect URI, or for a backchannel client the "
                + "jwks_uri in poll and ping modes and the backchannel_client_notification_endpoint in "
                + "push mode. None of these was registered");
        }

        // JSON ignores [AbsoluteUri], and a relative URI throws from Scheme or Host
        if (!uris.All(IsHttpsUri))
        {
            return ErrorFactory.InvalidClientMetadata(
                "Every URI a pairwise sector identifier is taken from must be an absolute https URI");
        }

        var hosts = uris.Select(uri => uri.Host).Distinct().ToArray();
        if (hosts.Length > 1)
        {
            // OpenID Connect Core 1.0 section 8.1: what is missing is sector_identifier_uri, not the redirect URIs, hence
            // invalid_client_metadata.
            return ErrorFactory.InvalidClientMetadata(
                "The client specified pairwise subject type, but its redirect URIs and the URI of its backchannel "
                + "delivery mode are on different hosts");
        }

        return hosts[0];
    }
}
