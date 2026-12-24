// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.Options;
using static Abblix.Oidc.Server.Model.ClientRegistrationRequest;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Validates the <c>offline_access_allowed</c> registration parameter, a server extension to RFC 7591 metadata: a
/// client registering itself may ask for the offline access the host grants new clients
/// (<see cref="NewClientOptions.OfflineAccessAllowed"/>) or for none, never for more.
/// </summary>
/// <remarks>
/// A client the host already gave more than it grants new clients keeps it through an update stating it, as RFC 7592
/// section 2.2 has a client send back the metadata it was returned, while one it did not cannot raise itself. An
/// update that makes such a client public is judged as a registration is.
/// </remarks>
/// <param name="options">The server's settings, whose <see cref="NewClientOptions.OfflineAccessAllowed"/> is the offline
/// access the host grants new clients, read at each request.</param>
public class OfflineAccessValidator(IOptionsMonitor<OidcOptions> options) : IClientRegistrationContextValidator
{
    /// <summary>
    /// Returns an <c>invalid_client_metadata</c> error when the client asks for offline access the host does not grant
    /// new clients and the client may not keep as one that already has it; <c>null</c> otherwise, a request stating
    /// none included.
    /// </summary>
    public Task<OidcError?> ValidateAsync(ClientRegistrationValidationContext context)
        => Task.FromResult(Validate(context));

    private OidcError? Validate(ClientRegistrationValidationContext context)
    {
        if (context.Request.StatedOfflineAccessAllowed is not true)
            return null;

        if (options.CurrentValue.NewClientOptions.OfflineAccessAllowed || AlreadyHas(context))
            return null;

        return ErrorFactory.InvalidClientMetadata(
            $"The server does not grant {Parameters.OfflineAccessAllowed} to a client registering itself");
    }

    /// <summary>
    /// Whether the request updates a client the host has already given offline access, and leaves it one that
    /// authenticates if it does now.
    /// </summary>
    private static bool AlreadyHas(ClientRegistrationValidationContext context)
    {
        switch (context.Operation)
        {
            case DynamicClientOperation.Register:
                return false;

            case DynamicClientOperation.Update:
                var stored = context.StoredClient ?? throw new InvalidOperationException(
                    $"An update is judged without the {nameof(context.StoredClient)} it replaces");
                return stored.OfflineAccessAllowed == true &&
                       !stored.BecomesPublicWith(context.Request.TokenEndpointAuthMethod);

            default:
                throw new InvalidOperationException($"Unsupported dynamic client operation: {context.Operation}");
        }
    }
}
