// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement;

/// <summary>
/// Processes requests to update existing client configurations per RFC 7592 Section 2.2.
/// Updates client metadata while preserving credentials and system-managed fields.
/// </summary>
[method: ActivatorUtilitiesConstructor]
public class UpdateClientRequestProcessor(
    IClientInfoManager clientInfoManager,
    IRegistrationAccessTokenService registrationAccessTokenService,
    IRegistrationAccessTokenStore registrationAccessTokenStore,
    ITokenIdGenerator tokenIdGenerator,
    TimeProvider clock,
    IOptionsMonitor<OidcOptions>? options) : IUpdateClientRequestProcessor
{
    /// <summary>
    /// Creates a processor giving an updated client the offline access a server gives new clients by default.
    /// </summary>
    public UpdateClientRequestProcessor(
        IClientInfoManager clientInfoManager,
        IRegistrationAccessTokenService registrationAccessTokenService,
        IRegistrationAccessTokenStore registrationAccessTokenStore,
        ITokenIdGenerator tokenIdGenerator,
        TimeProvider clock)
        : this(
            clientInfoManager, registrationAccessTokenService, registrationAccessTokenStore, tokenIdGenerator, clock,
            options: null)
    {
    }

    /// <summary>
    /// Processes a valid update client request, updating client metadata and returning updated configuration.
    /// </summary>
    /// <param name="request">The validated update request containing new client metadata.</param>
    /// <returns>A task that results in updated client configuration or an error response.</returns>
    /// <remarks>
    /// Per RFC 7592:
    /// - All client metadata can be updated except client_id, client_secret, and issuance timestamps
    /// - Omitted fields are treated as null/empty
    /// - A new registration_access_token may be issued
    /// - Client secrets cannot be updated via this endpoint (they're stored as hashes)
    /// </remarks>
    public async Task<Result<ReadClientSuccessfulResponse, OidcError>> ProcessAsync(ValidUpdateClientRequest request)
    {
        var model = request.RegistrationRequest;
        var existingClient = request.ClientInfo;
        var hostSettings = HostSettingsKept(existingClient, model);

        // Create updated client info, preserving immutable fields
        var updatedClient = new ClientInfo(existingClient.ClientId)
        {
            // Preserve client secrets (cannot be updated per RFC 7592)
            ClientSecrets = existingClient.ClientSecrets,

            // Update metadata from request
            TokenEndpointAuthMethod = model.TokenEndpointAuthMethod,
            AllowedResponseTypes = model.ResponseTypes,
            AllowedGrantTypes = model.GrantTypes,
            // Empty rather than null when the client registers none, matching registration: RFC 7592 section 2
            // replaces the whole metadata set, so a client dropping its redirect URIs must end up with an
            // empty set rather than an absent one.
            RedirectUris = model.RedirectUris ?? [],
            Jwks = model.Jwks,
            JwksUri = model.JwksUri,
            PkceRequired = model.PkceRequired,
            OfflineAccessAllowed = model.StatedOfflineAccessAllowed ??
                (options?.CurrentValue.NewClientOptions ?? new NewClientOptions()).OfflineAccessAllowed,
            // RFC 9449 section 5.2: dpop_bound_access_tokens - when omitted, defaults to false.
            RequireDPoP = model.DpopBoundAccessTokens ?? false,
            // RFC 9126 section 6 / RFC 9101 section 10.5 / RFC 8705 section 3.4: per-client FAPI-grade enforcement
            // flags - RFC 7592 update is a full replacement, so omission resets them to false.
            RequirePushedAuthorizationRequests = model.RequirePushedAuthorizationRequests ?? false,
            RequireSignedRequestObject = model.RequireSignedRequestObject ?? false,
            TlsClientCertificateBoundAccessTokens = model.TlsClientCertificateBoundAccessTokens ?? false,
            // RFC 9396 section 10: authorization_details_types per-client allowlist.
            AuthorizationDetailsTypes = model.AuthorizationDetailsTypes,
            // Non-standard extension: RFC 8693 Token Exchange per-client subject-token-type allowlist.
            TokenExchangeAllowedSubjectTokenTypes = model.TokenExchangeSubjectTokenTypes,
            // Non-standard extension: RFC 8693 Token Exchange per-client audience allowlist (default-deny).
            TokenExchangeAllowedAudiences = model.TokenExchangeAudiences,
            LogoUri = model.LogoUri,
            PolicyUri = model.PolicyUri,
            TermsOfServiceUri = model.TermsOfServiceUri,
            InitiateLoginUri = model.InitiateLoginUri,
            SubjectType = model.SubjectType,
            SectorIdentifier = existingClient.SectorIdentifier, // Preserve existing sector identifier
            SectorIdentifierUri = model.SectorIdentifierUri,
            PostLogoutRedirectUris = model.PostLogoutRedirectUris,
            BackChannelTokenDeliveryMode = model.BackChannelTokenDeliveryMode,
            BackChannelClientNotificationEndpoint = model.BackChannelClientNotificationEndpoint,
            BackChannelAuthenticationRequestSigningAlg = model.BackChannelAuthenticationRequestSigningAlg,
            BackChannelUserCodeParameter = model.BackChannelUserCodeParameter,
            ApplicationType = model.ApplicationType,
            Contacts = model.Contacts,
            ClientName = model.ClientName,
            ClientUri = model.ClientUri,
            DefaultMaxAge = model.DefaultMaxAge,
            RequireAuthTime = model.RequireAuthTime,
            DefaultAcrValues = model.DefaultAcrValues,
            IdentityTokenEncryptedResponseAlgorithm = model.IdTokenEncryptedResponseAlg,
            IdentityTokenEncryptedResponseEncryption = model.IdTokenEncryptedResponseEnc,
            UserInfoEncryptedResponseAlgorithm = model.UserInfoEncryptedResponseAlg,
            UserInfoEncryptedResponseEncryption = model.UserInfoEncryptedResponseEnc,
            IntrospectionEncryptedResponseAlgorithm = model.IntrospectionEncryptedResponseAlg,
            IntrospectionEncryptedResponseEncryption = model.IntrospectionEncryptedResponseEnc,
            AuthorizationEncryptedResponseAlgorithm = model.AuthorizationEncryptedResponseAlg,
            AuthorizationEncryptedResponseEncryption = model.AuthorizationEncryptedResponseEnc,
            RequestObjectSigningAlgorithm = model.RequestObjectSigningAlg,
            RequestObjectEncryptionAlgorithm = model.RequestObjectEncryptionAlg,
            RequestObjectEncryptionMethod = model.RequestObjectEncryptionEnc,
            TokenEndpointAuthSigningAlgorithm = model.TokenEndpointAuthSigningAlg,
            RequestUris = model.RequestUris ?? [],
            // RFC 7592 update is a full replacement: these must be re-applied or the update silently
            // drops them. Omitting AllowedScopes in particular reverted the client to "any scope"
            // (null = unrestricted), defeating the per-client scope enforcement on the update path.
            AllowedScopes = model.Scope,
            SoftwareId = model.SoftwareId,
            SoftwareVersion = model.SoftwareVersion,

            // RFC 7592 section 2.2 replaces the client metadata; what the host set on the client and no registration
            // metadata carries stays as it was, the security profile included, save what HostSettingsKept changes
            Trust = existingClient.Trust,
            SecurityProfile = existingClient.SecurityProfile,
            PlainPkceAllowed = hostSettings.PlainPkceAllowed,
            AuthorizationCodeExpiresIn = existingClient.AuthorizationCodeExpiresIn,
            AccessTokenExpiresIn = existingClient.AccessTokenExpiresIn,
            RefreshToken = existingClient.RefreshToken,
            IdentityTokenExpiresIn = existingClient.IdentityTokenExpiresIn,
            AllowedResponseModes = existingClient.AllowedResponseModes,
            LogoutTokenSignedResponseAlgorithm = existingClient.LogoutTokenSignedResponseAlgorithm,
            ForceUserClaimsInIdentityToken = existingClient.ForceUserClaimsInIdentityToken,
            ForceAuthorizationDetailsInIdentityToken = existingClient.ForceAuthorizationDetailsInIdentityToken,
            ResourceLocations = existingClient.ResourceLocations,
            AllowCrossClientSubjectTokenExchange = hostSettings.AllowCrossClientSubjectTokenExchange,
            AllowCrossClientIntrospection = existingClient.AllowCrossClientIntrospection,
            ClientAssertionAudiences = existingClient.ClientAssertionAudiences,
            ParseLoginHintTokenAsJwt = existingClient.ParseLoginHintTokenAsJwt,
            ExpiresAfter = existingClient.ExpiresAfter,
        };

        if (model.AuthorizationSignedResponseAlg.HasValue())
        {
            updatedClient.AuthorizationSignedResponseAlgorithm = model.AuthorizationSignedResponseAlg;
        }

        // Mirror the register path: these have non-null ClientInfo defaults (id_token → RS256,
        // userinfo/introspection → none), so a full-replacement update that omits them here would silently
        // reset a client's registered signing algorithm to the default and break its token signatures.
        if (model.UserInfoSignedResponseAlg.HasValue())
        {
            updatedClient.UserInfoSignedResponseAlgorithm = model.UserInfoSignedResponseAlg;
        }

        if (model.IntrospectionSignedResponseAlg.HasValue())
        {
            updatedClient.IntrospectionSignedResponseAlgorithm = model.IntrospectionSignedResponseAlg;
        }

        if (model.IdTokenSignedResponseAlg.HasValue())
        {
            updatedClient.IdentityTokenSignedResponseAlgorithm = model.IdTokenSignedResponseAlg;
        }

        // Update logout configuration using wrapper objects
        if (model.BackChannelLogoutUri != null)
        {
            updatedClient.BackChannelLogout = new (
                model.BackChannelLogoutUri,
                model.BackChannelLogoutSessionRequired ?? false);

            // The logout token lifetime is the host's, which no registration metadata carries
            if (existingClient.BackChannelLogout is { } stored)
                updatedClient.BackChannelLogout.LogoutTokenExpiresIn = stored.LogoutTokenExpiresIn;
        }

        if (model.FrontChannelLogoutUri != null)
        {
            updatedClient.FrontChannelLogout = new (
                model.FrontChannelLogoutUri,
                model.FrontChannelLogoutSessionRequired ?? false);
        }

        // Map tls_client_auth metadata if selected
        if (model.TokenEndpointAuthMethod == ClientAuthenticationMethods.TlsClientAuth)
        {
            updatedClient.TlsClientAuth = new()
            {
                SubjectDn = model.TlsClientAuthSubjectDn,
                SanDns = model.TlsClientAuthSanDns,
                SanUris = model.TlsClientAuthSanUri,
                SanIps = model.TlsClientAuthSanIp,
                SanEmails = model.TlsClientAuthSanEmail,
            };
        }

        // RFC 7592 section 5: rotate the registration access token on update. Recording a fresh jti
        // invalidates every token issued before this update, limiting the exposure window of a
        // leaked token to the period between rotations.
        var registrationAccessTokenId = tokenIdGenerator.GenerateTokenId();

        // Issued before anything is stored, so a failed issue leaves the client's current token working.
        var issuedAt = clock.GetUtcNow();
        var registrationAccessToken = await registrationAccessTokenService.IssueTokenAsync(
            updatedClient.ClientId,
            issuedAt,
            null,
            registrationAccessTokenId);

        await clientInfoManager.UpdateClientAsync(updatedClient);
        await registrationAccessTokenStore.SetTokenIdAsync(updatedClient.ClientId, registrationAccessTokenId);

        return new ReadClientSuccessfulResponse(RegisteredClientMetadata.Of(updatedClient))
        {
            ClientId = updatedClient.ClientId,
            ClientSecret = null, // Client secrets are stored as hashes and cannot be retrieved
            ClientSecretExpiresAt = GetClientSecretExpiresAt(updatedClient),
            RegistrationAccessToken = registrationAccessToken,
        };
    }

    /// <summary>
    /// Determines the latest expiration time among all client secrets.
    /// </summary>
    private static DateTimeOffset? GetClientSecretExpiresAt(ClientInfo client)
    {
        if (client.ClientSecrets == null)
            return null;

        DateTimeOffset? result = null;
        foreach (var secretExpiresAt in client.ClientSecrets.Select(s => s.ExpiresAt))
        {
            if (!secretExpiresAt.HasValue)
                continue;

            if (!result.HasValue || result.Value < secretExpiresAt.Value)
                result = secretExpiresAt;
        }

        return result;
    }

    /// <summary>
    /// What the host set on <paramref name="existing"/>, as the client keeps it through <paramref name="update"/>: one
    /// that becomes public holds <see cref="ClientInfo.PlainPkceAllowed"/> and
    /// <see cref="ClientInfo.AllowCrossClientSubjectTokenExchange"/> as a newly registered client does, since the host
    /// set them on a client that authenticates.
    /// </summary>
    private static ClientInfo HostSettingsKept(ClientInfo existing, ClientRegistrationRequest update)
    {
        if (!existing.BecomesPublicWith(update.TokenEndpointAuthMethod))
            return existing;

        var newlyRegistered = new ClientInfo(existing.ClientId);
        return existing with
        {
            PlainPkceAllowed = newlyRegistered.PlainPkceAllowed,
            AllowCrossClientSubjectTokenExchange = newlyRegistered.AllowCrossClientSubjectTokenExchange,
        };
    }
}
