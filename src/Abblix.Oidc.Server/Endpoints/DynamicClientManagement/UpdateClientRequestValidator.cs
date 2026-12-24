// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement;

/// <summary>
/// Validates an RFC 7592 section 2.2 update request: authenticates the registration access token and
/// confirms the client exists, then validates the supplied replacement metadata via the
/// update-specific keyed <see cref="IRegisterClientRequestValidator"/>. Also enforces the
/// RFC 7592 section 2.2 rule that the request body's <c>client_id</c> must match the authenticated client.
/// </summary>
/// <param name="clientRequestValidator">Validator for the registration access token.</param>
/// <param name="registrationRequestValidator">Update-flow metadata validator
/// (keyed by <see cref="RegistrationKey"/>).</param>
public class UpdateClientRequestValidator(
    IClientRequestValidator clientRequestValidator,
    [FromKeyedServices(UpdateClientRequestValidator.RegistrationKey)] IRegisterClientRequestValidator registrationRequestValidator)
    : IUpdateClientRequestValidator
{
    /// <summary>
    /// DI service key under which the update-specific
    /// <see cref="IRegisterClientRequestValidator"/> is registered, allowing the same
    /// validator interface to be used for both register and update flows.
    /// </summary>
    public const string RegistrationKey = nameof(UpdateClientRequestValidator);

    /// <inheritdoc />
    public async Task<Result<ValidUpdateClientRequest, OidcError>> ValidateAsync(UpdateClientRequest request)
    {
        // First validate client authentication (registration_access_token)
        var clientValidation = await clientRequestValidator.ValidateAsync(request.ClientRequest);
        var validClientRequest = clientValidation;

        if (validClientRequest.TryGetFailure(out var clientError))
            return clientError;

        var clientInfo = validClientRequest.GetSuccess();

        // RFC 7592 Section 2.2: client_id in request body must match authenticated client. The section names no code of
        // its own and sends an invalid field to the RFC 7591 section 3.2.2 errors, which name none for the request as such
        if (request.RegistrationRequest.ClientId != clientInfo.ClientInfo.ClientId)
        {
            return new OidcError(
                ErrorCodes.InvalidClientMetadata,
                "The client_id in the request body must match the authenticated client");
        }

        // Validate the registration request metadata using update-specific validator, against the registration the
        // request is authenticated for, which the update is then built from
        var storedClient = clientInfo.ClientInfo;
        var registrationValidation = await registrationRequestValidator.ValidateAsync(
            request.RegistrationRequest, storedClient);

        if (registrationValidation.TryGetFailure(out var registrationError))
            return registrationError;

        var validRegistration = registrationValidation.GetSuccess();

        // The identifiers of the client's end users follow from its subject type and its sector, so both stay
        var isPairwise = storedClient.SubjectType == SubjectTypes.Pairwise;
        if (isPairwise != (validRegistration.Model.SubjectType == SubjectTypes.Pairwise) ||
            isPairwise && !string.Equals(
                validRegistration.SectorIdentifier, PairwiseSectors.Of(storedClient).Identifier, StringComparison.Ordinal))
        {
            return new OidcError(
                ErrorCodes.InvalidClientMetadata,
                "The subject type and the sector of a registered client cannot change, since its end users would be given new " +
                "identifiers; a client that needs others registers anew");
        }

        // A sector taken from the redirect URIs is stored, so that the URIs updated here do not decide it anew
        if (isPairwise && storedClient.SectorIdentifier is null)
            storedClient = storedClient with { SectorIdentifier = validRegistration.SectorIdentifier };

        return new ValidUpdateClientRequest(request, storedClient, validRegistration.Model);
    }
}
