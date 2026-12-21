// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UriValidation;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Features.PairwiseIdentifiers;

/// <summary>
/// Where a pairwise client's sector comes from, and the rules that keep every identifier released to the client
/// within it: registration judges a request by them, and the grants and the logout token judge a stored client.
/// </summary>
/// <remarks>
/// OpenID Connect Core 1.0 section 8.1 takes the sector from the redirect URIs, and CIBA Core 1.0 section 4 puts the
/// <c>jwks_uri</c> (poll, ping) or the notification endpoint (push) in their place. A grant that delivers no
/// identifier to any of those is admitted only on a key the client proves from its <c>jwks_uri</c>.
/// </remarks>
internal static class PairwiseSectors
{
    /// <summary>
    /// A client's sector, and whether it is the client's own id, which no other client shares.
    /// </summary>
    public readonly record struct Sector(string Identifier, bool IsClientIdFallback);

    /// <summary>
    /// The metadata the rules read, from a registration request or from a stored client.
    /// </summary>
    public sealed record Metadata(
        string? SubjectType,
        string[] GrantTypes,
        Uri[] RedirectUris,
        string? DeliveryMode,
        Uri? NotificationEndpoint,
        Uri? JwksUri,
        bool HasInlineKeys,
        string TokenEndpointAuthMethod,
        Uri? BackChannelLogoutUri,
        bool HasSectorDocument)
    {
        public static Metadata From(ClientRegistrationRequest request) => new(
            request.SubjectType,
            request.GrantTypes,
            request.RedirectUris ?? [],
            request.BackChannelTokenDeliveryMode,
            request.BackChannelClientNotificationEndpoint,
            request.JwksUri,
            request.Jwks is { Keys.Length: > 0 },
            request.TokenEndpointAuthMethod,
            request.BackChannelLogoutUri,
            request.SectorIdentifierUri != null);

        public static Metadata From(ClientInfo client) => new(
            client.SubjectType,
            [..client.EffectiveGrantTypes],
            client.RedirectUris,
            client.BackChannelTokenDeliveryMode,
            client.BackChannelClientNotificationEndpoint,
            client.JwksUri,
            client.Jwks is { Keys.Length: > 0 },
            client.TokenEndpointAuthMethod,
            client.BackChannelLogout?.Uri,
            client.SectorIdentifierUri != null);
    }

    /// <summary>
    /// The sector the client's identifiers are sealed under.
    /// </summary>
    /// <remarks>
    /// Native clients register custom-scheme redirect URIs (RFC 8252 section 7.1), whose host is empty or an
    /// arbitrary segment, so only an absolute http(s) URI names a sector; letting the others in would merge unrelated
    /// apps into one. A backchannel URI is held to the same test, and only for a client with no redirect URI at all,
    /// so a native client does not fall into a shared jwks host. The client id is the last resort, and the sector of
    /// a client with none of those URIs, such as a client credentials configuration.
    /// </remarks>
    public static Sector Of(ClientInfo clientInfo)
    {
        if (clientInfo.SectorIdentifier is { } stored)
            return new Sector(stored, false);

        if (clientInfo.RedirectUris.FirstOrDefault(IsWebUri)?.Host is { } redirectHost)
            return new Sector(redirectHost, false);

        if (BackchannelSectorHost(clientInfo) is { } backchannelHost)
            return new Sector(backchannelHost, false);

        return new Sector(clientInfo.ClientId, true);
    }

    private static bool IsWebUri(Uri uri)
        => uri.IsAbsoluteUri && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

    private static string? BackchannelSectorHost(ClientInfo clientInfo)
        => clientInfo.RedirectUris.Length == 0 &&
           DeliveryModeUri(clientInfo.BackChannelTokenDeliveryMode,
               clientInfo.BackChannelClientNotificationEndpoint,
               clientInfo.JwksUri) is { } sectorUri &&
           IsWebUri(sectorUri)
            ? sectorUri.Host
            : null;

    /// <summary>
    /// The URI CIBA Core 1.0 section 4 puts in the redirect URI's place for the delivery mode, or null when the mode
    /// names none. A mode this server does not implement names none.
    /// </summary>
    private static Uri? DeliveryModeUri(string? deliveryMode, Uri? notificationEndpoint, Uri? jwksUri)
        => deliveryMode switch
        {
            BackchannelTokenDeliveryModes.Push => notificationEndpoint,
            BackchannelTokenDeliveryModes.Poll or BackchannelTokenDeliveryModes.Ping => jwksUri,
            _ => null,
        };

    /// <summary>
    /// The URIs a sector identifier document has to list, and the sector is taken from when there is none: the
    /// redirect URIs and the URI of the delivery mode.
    /// </summary>
    public static IEnumerable<Uri> DocumentedUris(Metadata metadata)
    {
        foreach (var redirectUri in metadata.RedirectUris)
            yield return redirectUri;

        if (DeliveryModeUri(metadata.DeliveryMode, metadata.NotificationEndpoint, metadata.JwksUri) is { } modeUri)
            yield return modeUri;
    }

    /// <summary>
    /// Why the key the client's grants need is not proven by the <c>jwks_uri</c>, or null when they need none or it
    /// is. Asked before anything is fetched.
    /// </summary>
    /// <remarks>
    /// The keys of a client are the inline ones and those fetched from the <c>jwks_uri</c> together, so inline keys
    /// would let the client prove a key it holds without publishing it at the URI.
    /// </remarks>
    public static string? WhyKeyUnproven(Metadata metadata)
        => metadata.SubjectType == SubjectTypes.Pairwise && NeedsKeyProof(metadata) ? WhyKeyIsNotPublished(metadata) : null;

    private static string? WhyKeyIsNotPublished(Metadata metadata)
    {
        if (!ProvesByKey(metadata.TokenEndpointAuthMethod))
        {
            return "A pairwise client of this grant has no URI to deliver to, so it must authenticate with "
                   + $"{ClientAuthenticationMethods.PrivateKeyJwt} or {ClientAuthenticationMethods.SelfSignedTlsClientAuth}"
                   + " and publish its keys at a jwks_uri";
        }

        if (!IsHttpsUri(metadata.JwksUri))
            return "A pairwise client of this grant must have an absolute https jwks_uri";

        if (metadata.HasInlineKeys)
            return "A pairwise client of this grant must publish all its keys at the jwks_uri, not inline in jwks";

        return null;
    }

    /// <summary>
    /// Why a URI the client's grants or logout deliver through lies outside the sector, or null when none does.
    /// Asked once the sector is known.
    /// </summary>
    public static string? WhyOutside(Metadata metadata, string sector)
    {
        if (metadata.SubjectType != SubjectTypes.Pairwise)
            return null;

        return WhyGrantsOutside(metadata, sector) ?? WhyLogoutOutside(metadata, sector);
    }

    private static string? WhyGrantsOutside(Metadata metadata, string sector)
    {
        if (NeedsKeyProof(metadata) && WhyKeysOutside(metadata, sector) is { } keysOutside)
            return keysOutside;

        if (UsesPush(metadata) && !IsWithin(metadata.NotificationEndpoint, HostsWithin(metadata, sector)))
            return "The notification endpoint of a pairwise client must be on a host of its sector";

        return null;
    }

    private static string? WhyKeysOutside(Metadata metadata, string sector)
        => IsWithin(metadata.JwksUri, HostsWithin(metadata, sector))
            ? null
            : "The jwks_uri of a pairwise client must be on a host of its sector";

    // The scheme of a logout URI is the business of BackChannelLogoutUriValidator; here only its host decides
    private static string? WhyLogoutOutside(Metadata metadata, string sector)
        => metadata.BackChannelLogoutUri is { } logoutUri &&
           !(IsWebUri(logoutUri) && HostsWithin(metadata, sector).Contains(logoutUri.Host, StringComparer.OrdinalIgnoreCase))
            ? "The backchannel logout URI of a pairwise client must be on a host of its sector"
            : null;

    /// <summary>
    /// The hosts a URI may be on and still belong to the sector: the sector itself and the redirect URIs' hosts,
    /// and the delivery mode URI's, which a sector identifier document has vouched for.
    /// </summary>
    private static string[] HostsWithin(Metadata metadata, string sector)
    {
        var hosts = metadata.RedirectUris.Where(IsWebUri).Select(uri => uri.Host).Append(sector);

        if (metadata.HasSectorDocument &&
            DeliveryModeUri(metadata.DeliveryMode, metadata.NotificationEndpoint, metadata.JwksUri) is { } modeUri &&
            IsWebUri(modeUri))
        {
            hosts = hosts.Append(modeUri.Host);
        }

        return [..hosts];
    }

    private static bool IsWithin(Uri? uri, string[] hosts)
        => IsHttpsUri(uri) && hosts.Contains(uri!.Host, StringComparer.OrdinalIgnoreCase);

    private static bool IsHttpsUri(Uri? uri) => uri is { IsAbsoluteUri: true, Scheme: "https" };

    private static bool UsesPush(Metadata metadata)
        => metadata.GrantTypes.Contains(GrantTypes.Ciba) && metadata.DeliveryMode == BackchannelTokenDeliveryModes.Push;

    /// <summary>
    /// Whether a grant of the client releases an identifier to nobody a URI within the sector reaches: any grant but
    /// those that redirect, refresh a grant already given, or name no end user, and CIBA unless it pushes.
    /// </summary>
    private static bool NeedsKeyProof(Metadata metadata)
        => metadata.GrantTypes.Any(grantType => grantType switch
        {
            GrantTypes.AuthorizationCode or GrantTypes.Implicit => false,
            GrantTypes.RefreshToken or GrantTypes.ClientCredentials => false,
            GrantTypes.Ciba => metadata.DeliveryMode != BackchannelTokenDeliveryModes.Push,
            _ => true,
        });

    private static bool ProvesByKey(string tokenEndpointAuthMethod)
        => string.Equals(tokenEndpointAuthMethod, ClientAuthenticationMethods.PrivateKeyJwt, StringComparison.OrdinalIgnoreCase) ||
           string.Equals(tokenEndpointAuthMethod, ClientAuthenticationMethods.SelfSignedTlsClientAuth, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether the stored client may be given an end user's identifier by <paramref name="grantType"/>.
    /// </summary>
    public static bool Admits(ClientInfo client, string grantType)
    {
        if (client.SubjectType != SubjectTypes.Pairwise)
            return true;

        var sector = Of(client);
        if (sector.IsClientIdFallback)
            return true;

        var metadata = Metadata.From(client) with { GrantTypes = [grantType] };
        return WhyKeyUnproven(metadata) is null && WhyGrantsOutside(metadata, sector.Identifier) is null;
    }

    /// <summary>
    /// Whether the stored client may redeem an authorization code delivered to <paramref name="redirectUri"/>: the
    /// identifier it names is sealed for the sector the client has now, so the URI must still be one of its own.
    /// </summary>
    public static bool AdmitsCodeDeliveredTo(ClientInfo client, Uri? redirectUri)
        => IsHeldToNoSector(client) ||
           redirectUri is not null && UriValidatorFactory.CreateForRedirectUris(client.RedirectUris).IsValid(redirectUri);

    /// <summary>
    /// Whether the stored client may be sent the tokens of a push request taken for <paramref name="endpoint"/>.
    /// </summary>
    public static bool AdmitsPushDeliveredTo(ClientInfo client, Uri? endpoint)
        => IsHeldToNoSector(client) ||
           endpoint is not null && endpoint == client.BackChannelClientNotificationEndpoint;

    private static bool IsHeldToNoSector(ClientInfo client)
        => client.SubjectType != SubjectTypes.Pairwise || Of(client).IsClientIdFallback;

    /// <summary>
    /// Whether the stored client may be told the identifier of an end user in a token issued to another client, which
    /// no redirect or delivery URI of its own carries to it: its sector is proven by its key alone.
    /// </summary>
    public static bool AdmitsIdentifiersOfOtherClientsTokens(ClientInfo client)
    {
        if (client.SubjectType != SubjectTypes.Pairwise)
            return true;

        var sector = Of(client);
        if (sector.IsClientIdFallback)
            return true;

        var metadata = Metadata.From(client);
        return WhyKeyIsNotPublished(metadata) is null && WhyKeysOutside(metadata, sector.Identifier) is null;
    }

    /// <summary>
    /// Whether a logout token for the stored client may carry the end user's identifier.
    /// </summary>
    public static bool AdmitsLogoutSubject(ClientInfo client)
    {
        if (client.SubjectType != SubjectTypes.Pairwise)
            return true;

        var sector = Of(client);
        return sector.IsClientIdFallback || WhyLogoutOutside(Metadata.From(client), sector.Identifier) is null;
    }
}
