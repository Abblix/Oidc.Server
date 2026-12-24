// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;

using Abblix.Oidc.Server.MinimalApi.Formatters.Interfaces;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats dynamic client registration results (RFC 7591) as <see cref="IResult"/>: a 201 with the registered client
/// configuration on success, or the JSON OAuth error on failure.
/// </summary>
/// <param name="uriBuilder">Builds the <c>registration_client_uri</c> for the registered client.</param>
public class RegisterClientResponseFormatter(RegistrationClientUriBuilder uriBuilder) : IRegisterClientResponseFormatter
{
    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(
        ClientRegistrationRequest request, Result<ClientRegistrationSuccessResponse, OidcError> response)
        => Task.FromResult(response.Match(
            onSuccess: success => FormatSuccess(request, success),
            onFailure: error => error.Format(StatusCodes.Status400BadRequest)));

    private IResult FormatSuccess(ClientRegistrationRequest request, ClientRegistrationSuccessResponse success)
    {
        var modelResponse = new ClientRegistrationResponse(success)
        {
            ClientId = success.ClientId,
            ClientIdIssuedAt = success.ClientIdIssuedAt,

            ClientSecret = success.ClientSecret,
            ClientSecretExpiresAt = success.ClientSecretExpiresAt ?? DateTimeOffset.UnixEpoch,

            RegistrationAccessToken = success.RegistrationAccessToken,

            RegistrationClientUri = success.RegistrationAccessToken.HasValue()
                ? uriBuilder.Build(success.ClientId)
                : null,

            // A registration processor of the host may leave these for the request to answer
            InitiateLoginUri = success.InitiateLoginUri ?? request.InitiateLoginUri,
            TokenEndpointAuthMethod = success.TokenEndpointAuthMethod ?? request.TokenEndpointAuthMethod,
            Scope = success.Scope ?? request.Scope,
            SoftwareId = success.SoftwareId ?? request.SoftwareId,
            SoftwareVersion = success.SoftwareVersion ?? request.SoftwareVersion,
            SoftwareStatement = request.SoftwareStatement,
        };

        return Results.Json(modelResponse, statusCode: StatusCodes.Status201Created);
    }
}
