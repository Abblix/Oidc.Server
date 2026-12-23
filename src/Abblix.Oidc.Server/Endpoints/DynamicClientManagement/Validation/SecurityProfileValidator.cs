// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Fail-loud companion to the request-time profile enforcement: rejects a registration whose declared
/// response types or token delivery mode can never satisfy the security profile the client falls under,
/// so the contradiction surfaces at registration with a clear <c>invalid_client_metadata</c> diagnostic instead of as a
/// per-request rejection the client has to reverse-engineer later. Whether a client is held to a
/// profile is a server-side policy decision: a dynamically registered client cannot declare one, so it
/// inherits the server-wide <see cref="OidcOptions.DefaultSecurityProfile"/>. An update is judged under the profile
/// the host holds the stored client to on top of that default.
/// </summary>
/// <param name="options">Provides the server-wide default profile a registered client inherits.</param>
public class SecurityProfileValidator(IOptions<OidcOptions> options) : SyncClientRegistrationContextValidator
{
    /// <summary>
    /// Returns an <c>invalid_client_metadata</c> error describing how the requested metadata
    /// conflicts with the security profile the client is held to, or <c>null</c> when the registration is
    /// self-consistent (including when no profile applies).
    /// </summary>
    protected override OidcError? Validate(ClientRegistrationValidationContext context)
    {
        var requirements = context.SecurityProfileRequirementsUnder(options.Value.DefaultSecurityProfile);
        IReadOnlyList<string> violations =
        [
            ..SecurityProfileConsistency.FindViolations(
                context.Request.ResponseTypes, context.Request.TokenEndpointAuthMethod, requirements),
            ..SecurityProfileConsistency.FindTokenDeliveryViolations(
                context.Request.BackChannelTokenDeliveryMode, requirements),
        ];

        return violations.Count == 0
            ? null
            : ErrorFactory.InvalidClientMetadata(string.Join("; ", violations));
    }
}
