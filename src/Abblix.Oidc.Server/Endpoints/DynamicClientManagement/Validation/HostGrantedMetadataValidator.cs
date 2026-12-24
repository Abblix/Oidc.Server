// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Options;
using Parameters = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Holds the registration members that say what a client may reach, its allowed resources, its token exchange
/// audiences and its grant types, to the sets the host grants in <see cref="NewClientOptions"/>: a client may narrow
/// them, never widen them, so the limit on a client is never set by the client it limits.
/// </summary>
/// <remarks>
/// The sets hold in every registration mode, an initial access token or a trusted software statement included, and for
/// an RFC 7592 update of any client, whatever trust it was stored with: the host lists what a new client may reach, so
/// a mode that vets the registrant decides who registers, never what the client gets. It judges the request after a
/// trusted software statement has replaced the metadata it carries, so a statement adds nothing the host's sets do
/// not hold. Unset audiences let a client name none.
/// </remarks>
/// <param name="options">The server options carrying the host's sets.</param>
public class HostGrantedMetadataValidator(IOptionsMonitor<OidcOptions> options) : SyncClientRegistrationContextValidator
{
    /// <inheritdoc />
    protected override OidcError? Validate(TenantDefinition tenant, ClientRegistrationValidationContext context)
    {
        var granted = options.CurrentValue.NewClientOptions;
        var request = context.Request;

        return WithinGranted(
                   Whole(request.AllowedResources),
                   Whole(granted.AllowedResources),
                   Parameters.AllowedResources)
               ?? WithinGranted(
                   request.TokenExchangeAudiences,
                   granted.TokenExchangeAudiences,
                   Parameters.TokenExchangeAudiences)
               ?? WithinAllowedGrantTypes(request.GrantTypes, granted.GrantTypesAllowed);
    }

    /// <summary>
    /// The refusal of a grant type in <paramref name="requested"/> outside <paramref name="allowed"/>, or null.
    /// </summary>
    /// <remarks>
    /// Refused rather than replaced, though RFC 7591 section 2 permits either, with <c>invalid_client_metadata</c>,
    /// which section 3.2.2 defines for a metadata value the server rejects: a client asking for a grant type learns it
    /// was not given one from the refusal, while a replaced list would register it without the grant it means to use,
    /// and without the <c>authorization_code</c> or <c>implicit</c> grant its response types need.
    /// </remarks>
    private static OidcError? WithinAllowedGrantTypes(string[] requested, IReadOnlyList<string> allowed)
    {
        var outside = requested.Where(grantType => !allowed.Contains(grantType, StringComparer.Ordinal)).ToArray();
        return outside.Length > 0
            ? ErrorFactory.InvalidClientMetadata(
                $"The server does not grant the {Parameters.GrantTypes} value {outside[0] ?? "null"}")
            : null;
    }

    /// <summary>
    /// Each of <paramref name="resources"/> with its user info and fragment, which <see cref="Uri"/> equality passes over.
    /// </summary>
    private static string?[]? Whole(Uri?[]? resources) => resources is null
        ? null
        : Array.ConvertAll(resources, uri => uri is { IsAbsoluteUri: true } ? uri.AbsoluteUri : uri?.OriginalString);

    /// <summary>
    /// The refusal of a value of <paramref name="sent"/> outside <paramref name="granted"/>, or null.
    /// </summary>
    private static OidcError? WithinGranted(string?[]? sent, string?[]? granted, string member)
    {
        // Every value is read, one naming nothing included, which the host's set does not hold either
        var outside = (sent ?? []).Where(value => granted is null || !granted.Contains(value)).ToArray();
        return outside.Length > 0
            ? ErrorFactory.InvalidClientMetadata(
                $"The server does not grant the {member} value {outside[0] ?? "null"}")
            : null;
    }
}
