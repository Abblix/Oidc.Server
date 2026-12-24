// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement;

/// <summary>
/// Processes requests to update existing client configurations per RFC 7592 Section 2.2.
/// Updates client metadata while preserving credentials and system-managed fields.
/// </summary>
/// <param name="logger">Records the replaced registration.</param>
/// <param name="clientInfoManager">Stores the updated client.</param>
/// <param name="registrationAccessTokenService">Issues the rotated registration access token.</param>
/// <param name="tokenIdGenerator">Generates the rotated registration access token id.</param>
/// <param name="clock">Provides the issue time.</param>
/// <param name="clientSecretEncryptor">Decrypts the secret the tenant kept encrypted.</param>
/// <param name="options">The server's settings, whose <see cref="OidcOptions.NewClientOptions"/> hold the defaults a
/// client takes when its metadata omits them, its scope among them, read as the update is built.</param>
public class UpdateClientRequestProcessor(
    ILogger<UpdateClientRequestProcessor> logger,
    IClientInfoManager clientInfoManager,
    IRegistrationAccessTokenService registrationAccessTokenService,
    ITokenIdGenerator tokenIdGenerator,
    TimeProvider clock,
    IClientSecretEncryptor clientSecretEncryptor,
    IOptionsMonitor<OidcOptions> options) : IUpdateClientRequestProcessor
{
    private readonly ClientRegistrationsLog _registrations = new(logger);

    /// <summary>
    /// Processes a valid update client request, updating client metadata and returning updated configuration.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="request">The validated update request containing new client metadata.</param>
    /// <returns>A task that results in updated client configuration or an error response.</returns>
    /// <remarks>
    /// Per RFC 7592:
    /// - All client metadata can be updated except client_id, client_secret, and issuance timestamps
    /// - Omitted fields are treated as null/empty
    /// - A new registration_access_token may be issued
    /// - Client secrets cannot be updated via this endpoint; the one issued is returned as a read returns it
    /// </remarks>
    public async Task<Result<ReadClientSuccessfulResponse, OidcError>> ProcessAsync(TenantDefinition tenant, ValidUpdateClientRequest request)
    {
        var existingClient = request.Client.ClientInfo;
        var newClientOptions = options.CurrentValue.NewClientOptions;

        // RFC 7592 section 2.2 replaces metadata, not credentials: secrets, the sector identifier and what
        // HostSettingsKept returns are kept.
        var updatedClient = new ClientInfoBuilder(existingClient.ClientId, request.RegistrationRequest)
            .WithSectorIdentifier(existingClient.SectorIdentifier)
            .WithSoftwareStatement(existingClient.SoftwareStatement)
            .WithHostSettingsOf(HostSettingsKept(existingClient, request.RegistrationRequest))
            .WithDefaultScope(newClientOptions.Scope)
            .WithDefaultAllowedResources(newClientOptions.AllowedResources)
            .WithDefaultTokenExchangeAudiences(newClientOptions.TokenExchangeAudiences)
            .WithDefaultOfflineAccess(newClientOptions.OfflineAccess)
            .WithOfflineAccessWithUserAgentAccessToken(newClientOptions.AllowOfflineAccessWithUserAgentAccessToken)
            .WithClientAssertionAudiences(newClientOptions.ClientAssertionAudiences.AdmittedBy(
                SecurityProfileRequirements.For(tenant, existingClient)))
            .WithClientSecrets(existingClient.ClientSecrets)
            .Build();

        // RFC 7592 sections 3 and 5: echo the stored state and rotate the token, so leaked predecessors die; only the
        // registration this request authenticated against is replaced.
        var registrationAccessTokenId = tokenIdGenerator.GenerateTokenId();

        // Issued before the rotation is stored, so a failed issue leaves the client's current token working.
        var issuedAt = clock.GetUtcNow();
        var registrationAccessToken = await registrationAccessTokenService.IssueTokenAsync(
            tenant,
            updatedClient.ClientId,
            issuedAt,
            null,
            registrationAccessTokenId);

        if (!await clientInfoManager.TryUpdateClientAsync(tenant, 
                request.Client, new RegisteredClient(updatedClient, registrationAccessTokenId)))
        {
            return new OidcError(ErrorCodes.InvalidToken, "The access token unauthorized");
        }

        _registrations.Updated(tenant, updatedClient);

        return new ReadClientSuccessfulResponse(RegisteredClientMetadata.Of(updatedClient))
        {
            ClientId = updatedClient.ClientId,
            // RFC 7592 Appendix A.1: the client's current credentials "MUST be included in the client information
            // response" of a read or an update alike, and the update keeps the secret issued
            ClientSecret = IssuedClientSecret.Of(tenant, updatedClient, clientSecretEncryptor),
            ClientSecretExpiresAt = IssuedClientSecret.ExpiresAt(updatedClient),
            RegistrationAccessToken = registrationAccessToken,
        };
    }

    /// <summary>
    /// What the host set on <paramref name="existing"/>, as the client keeps it through <paramref name="update"/>: one
    /// that becomes public holds the permissions of a newly registered client, since the host gave its own to a client
    /// that authenticates.
    /// </summary>
    private static ClientInfo HostSettingsKept(ClientInfo existing, ClientRegistrationRequest update)
    {
        var newlyRegistered = new ClientInfo(existing.ClientId);
        return (existing.ClientType, ClientInfo.ClientTypeOf(update.TokenEndpointAuthMethod)) switch
        {
            (ClientType.Confidential, ClientType.Public) => existing with
            {
                PlainPkceAllowed = newlyRegistered.PlainPkceAllowed,
                CrossClientSubjectTokenExchange = newlyRegistered.CrossClientSubjectTokenExchange,
            },
            (ClientType.Public, ClientType.Public) or (_, ClientType.Confidential) => existing,
            var clientTypes => throw new InvalidOperationException(
                $"Unexpected {nameof(ClientType)}: {clientTypes}"),
        };
    }
}
