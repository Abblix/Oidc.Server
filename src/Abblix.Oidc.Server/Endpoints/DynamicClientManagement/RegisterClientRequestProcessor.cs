// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement;

/// <summary>
/// Handles the registration of new clients by generating the necessary credentials and adding client information to
/// the system. Ensures the secure and compliant registration of clients as per OAuth 2.0 and OpenID Connect standards.
/// </summary>
/// <param name="credentialFactory">Creates the client identifier and the client secret.</param>
/// <param name="clientInfoManager">Stores the registered client.</param>
/// <param name="clock">Stamps the moment of the registration.</param>
/// <param name="tokenIdGenerator">Generates the identifier of the registration access token.</param>
/// <param name="registrationAccessTokenService">Issues the registration access token.</param>
/// <param name="registrationAccessTokenStore">Binds the registration access token to the client.</param>
/// <param name="newClientOptions">What the host sets on every new client.</param>
[method: ActivatorUtilitiesConstructor]
public class RegisterClientRequestProcessor(
    IClientCredentialFactory credentialFactory,
    IClientInfoManager clientInfoManager,
    TimeProvider clock,
    ITokenIdGenerator tokenIdGenerator,
    IRegistrationAccessTokenService registrationAccessTokenService,
    IRegistrationAccessTokenStore registrationAccessTokenStore,
    NewClientOptions? newClientOptions) : IRegisterClientRequestProcessor
{
    /// <summary>
    /// Creates a processor that gives a new client no settings of the host beyond the registered metadata.
    /// </summary>
    /// <param name="credentialFactory">Creates the client identifier and the client secret.</param>
    /// <param name="clientInfoManager">Stores the registered client.</param>
    /// <param name="clock">Stamps the moment of the registration.</param>
    /// <param name="tokenIdGenerator">Generates the identifier of the registration access token.</param>
    /// <param name="registrationAccessTokenService">Issues the registration access token.</param>
    /// <param name="registrationAccessTokenStore">Binds the registration access token to the client.</param>
    public RegisterClientRequestProcessor(
        IClientCredentialFactory credentialFactory,
        IClientInfoManager clientInfoManager,
        TimeProvider clock,
        ITokenIdGenerator tokenIdGenerator,
        IRegistrationAccessTokenService registrationAccessTokenService,
        IRegistrationAccessTokenStore registrationAccessTokenStore)
        : this(
            credentialFactory,
            clientInfoManager,
            clock,
            tokenIdGenerator,
            registrationAccessTokenService,
            registrationAccessTokenStore,
            newClientOptions: null)
    {
    }

    /// <summary>
    /// Processes a valid client registration request, generating and storing the client's credentials and configuration.
    /// </summary>
    /// <param name="request">The client registration request containing the necessary details for registering
    /// a new client.</param>
    /// <returns>A task that results in a Result containing the client ID,
    /// client secret and registration access token, along with other registration details.</returns>
    /// <remarks>
    /// This method orchestrates the client registration process, starting from generating a unique client ID
    /// and secret (if required) to issuing a registration access token. It ensures that all registered clients
    /// are compliant with the system's security standards and the OAuth 2.0 and OpenID Connect protocols.
    /// The method also handles the storage of client information, facilitating future authentication and
    /// authorization processes.
    /// </remarks>
    public async Task<Result<ClientRegistrationSuccessResponse, OidcError>> ProcessAsync(ValidClientRegistrationRequest request)
    {
        var model = request.Model;

        var issuedAt = clock.GetUtcNow();
        var credentials = credentialFactory.Create(model.TokenEndpointAuthMethod, model.ClientId);
        var clientInfo = ToClientInfo(model, credentials, request.SectorIdentifier);

        await clientInfoManager.AddClientAsync(clientInfo);

        // Record the jti of the issued registration access token so the management endpoint can
        // bind the token to this client (RFC 7592 §5).
        var registrationAccessTokenId = tokenIdGenerator.GenerateTokenId();
        await registrationAccessTokenStore.SetTokenIdAsync(credentials.ClientId, registrationAccessTokenId);

        var registrationAccessToken = await registrationAccessTokenService.IssueTokenAsync(
            credentials.ClientId,
            issuedAt,
            clientInfo.ExpiresAfter,
            registrationAccessTokenId);

        var response = new ClientRegistrationSuccessResponse(
            credentials.ClientId,
            issuedAt,
            registrationAccessToken)
        {
            ClientSecret = credentials.ClientSecret,
            ClientSecretExpiresAt = credentials.ExpiresAt,
            // RFC 7591 §3.2.1: echo registered metadata so the client can confirm what was
            // registered (including server-assigned defaults) without a follow-up read.
            TokenEndpointAuthMethod = clientInfo.TokenEndpointAuthMethod,
            ApplicationType = clientInfo.ApplicationType,
            RedirectUris = clientInfo.RedirectUris,
            // RFC 7591 §3.2.1: grant_types/response_types/scope are read back from the stored
            // ClientInfo, not from the request - this is what makes server-assigned defaults
            // (authorization_code / code when omitted) visible to the client.
            GrantTypes = clientInfo.EffectiveGrantTypes,
            ResponseTypes = clientInfo.EffectiveResponseTypes,
            Scope = clientInfo.AllowedScopes,
            ClientName = clientInfo.ClientName,
            LogoUri = clientInfo.LogoUri,
            SubjectType = clientInfo.SubjectType,
            SectorIdentifierUri = Uri.TryCreate(clientInfo.SectorIdentifier, UriKind.Absolute, out var sectorUri) ? sectorUri : null,
            JwksUri = clientInfo.JwksUri,
            UserInfoEncryptedResponseAlg = clientInfo.UserInfoEncryptedResponseAlgorithm,
            UserInfoEncryptedResponseEnc = clientInfo.UserInfoEncryptedResponseEncryption,

            // RFC 9701: echo the registered introspection response algorithms. The signed algorithm is omitted
            // when it is the implicit "none" default so the response only advertises an explicit opt-in.
            IntrospectionSignedResponseAlg = clientInfo.IntrospectionSignedResponseAlgorithm switch
            {
                SigningAlgorithms.None => null,
                _ => clientInfo.IntrospectionSignedResponseAlgorithm,
            },
            IntrospectionEncryptedResponseAlg = clientInfo.IntrospectionEncryptedResponseAlgorithm,
            IntrospectionEncryptedResponseEnc = clientInfo.IntrospectionEncryptedResponseEncryption,

            Contacts = clientInfo.Contacts,
            RequestUris = clientInfo.RequestUris,
            InitiateLoginUri = clientInfo.InitiateLoginUri,
            TlsClientAuthSubjectDn = clientInfo.TlsClientAuth?.SubjectDn,
            TlsClientAuthSanDns = clientInfo.TlsClientAuth?.SanDns,
            TlsClientAuthSanUri = clientInfo.TlsClientAuth?.SanUris,
            TlsClientAuthSanIp = clientInfo.TlsClientAuth?.SanIps,
            TlsClientAuthSanEmail = clientInfo.TlsClientAuth?.SanEmails,
            DpopBoundAccessTokens = clientInfo.RequireDPoP,
            RequirePushedAuthorizationRequests = clientInfo.RequirePushedAuthorizationRequests,
            RequireSignedRequestObject = clientInfo.RequireSignedRequestObject,
            TlsClientCertificateBoundAccessTokens = clientInfo.TlsClientCertificateBoundAccessTokens,
            AuthorizationDetailsTypes = clientInfo.AuthorizationDetailsTypes,
            TokenExchangeSubjectTokenTypes = clientInfo.TokenExchangeAllowedSubjectTokenTypes,
            TokenExchangeAudiences = clientInfo.TokenExchangeAllowedAudiences,
        };

        return response;
    }

    /// <summary>
    /// Converts the registration request and credentials into a ClientInfo entity for storage.
    /// </summary>
    private ClientInfo ToClientInfo(
        ClientRegistrationRequest model,
        ClientCredentials credentials,
        string? sectorIdentifier)
    {
        var clientInfo = new ClientInfo(credentials.ClientId)
        {
            TokenEndpointAuthMethod = model.TokenEndpointAuthMethod,
            AllowedResponseTypes = model.ResponseTypes,
            AllowedGrantTypes = model.GrantTypes,
            // A client that registers none has none: the flows that redirect are the ones that require
            // them, and a device-flow or CIBA client runs neither. Empty rather than null so every reader
            // downstream - the authorization endpoint's redirect check among them - sees a set to compare
            // against instead of having to ask whether there is one.
            RedirectUris = model.RedirectUris ?? [],
            Jwks = model.Jwks,
            JwksUri = model.JwksUri,
            PkceRequired = model.PkceRequired,
            OfflineAccessAllowed = model.OfflineAccessAllowed,
            // RFC 9449 §5.2: dpop_bound_access_tokens - when omitted, defaults to false.
            RequireDPoP = model.DpopBoundAccessTokens ?? false,
            // RFC 9126 §6 / RFC 9101 §10.5 / RFC 8705 §3.4: per-client FAPI-grade enforcement
            // flags - when omitted, default to false.
            RequirePushedAuthorizationRequests = model.RequirePushedAuthorizationRequests ?? false,
            RequireSignedRequestObject = model.RequireSignedRequestObject ?? false,
            TlsClientCertificateBoundAccessTokens = model.TlsClientCertificateBoundAccessTokens ?? false,
            // RFC 9396 §10: authorization_details_types per-client allowlist.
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
            SectorIdentifier = sectorIdentifier,
            PostLogoutRedirectUris = model.PostLogoutRedirectUris,
            BackChannelTokenDeliveryMode = model.BackChannelTokenDeliveryMode,
            BackChannelClientNotificationEndpoint = model.BackChannelClientNotificationEndpoint,
            BackChannelAuthenticationRequestSigningAlg = model.BackChannelAuthenticationRequestSigningAlg,
            BackChannelUserCodeParameter = model.BackChannelUserCodeParameter,
            AllowedScopes = model.Scope,
            SoftwareId = model.SoftwareId,
            SoftwareVersion = model.SoftwareVersion,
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
            ClientAssertionAudiences = newClientOptions?.ClientAssertionAudiences,
        };

        // Map tls_client_auth metadata if selected
        if (model.TokenEndpointAuthMethod == ClientAuthenticationMethods.TlsClientAuth)
        {
            clientInfo.TlsClientAuth = new ()
            {
                SubjectDn = model.TlsClientAuthSubjectDn,
                SanDns = model.TlsClientAuthSanDns,
                SanUris = model.TlsClientAuthSanUri,
                SanIps = model.TlsClientAuthSanIp,
                SanEmails = model.TlsClientAuthSanEmail,
            };
        }

        if (credentials.ClientSecret.HasValue())
        {
            clientInfo.ClientSecrets =
            [
                new ClientSecret
                {
                    Value = clientInfo.TokenEndpointAuthMethod switch
                    {
                        ClientAuthenticationMethods.ClientSecretJwt => credentials.ClientSecret,
                        _ => null,
                    },
                    Sha512Hash = credentials.Sha512Hash,
                    ExpiresAt = credentials.ExpiresAt,
                }
            ];
        }

        if (model.RequestUris != null)
        {
            clientInfo.RequestUris = model.RequestUris;
        }

        if (model.UserInfoSignedResponseAlg.HasValue())
        {
            clientInfo.UserInfoSignedResponseAlgorithm = model.UserInfoSignedResponseAlg;
        }

        if (model.IntrospectionSignedResponseAlg.HasValue())
        {
            clientInfo.IntrospectionSignedResponseAlgorithm = model.IntrospectionSignedResponseAlg;
        }

        if (model.IdTokenSignedResponseAlg.HasValue())
        {
            clientInfo.IdentityTokenSignedResponseAlgorithm = model.IdTokenSignedResponseAlg;
        }

        if (model.AuthorizationSignedResponseAlg.HasValue())
        {
            clientInfo.AuthorizationSignedResponseAlgorithm = model.AuthorizationSignedResponseAlg;
        }

        if (model.BackChannelLogoutUri != null)
        {
            clientInfo.BackChannelLogout = new (
                model.BackChannelLogoutUri,
                model.BackChannelLogoutSessionRequired ?? false);
        }

        if (model.FrontChannelLogoutUri != null)
        {
            clientInfo.FrontChannelLogout = new (
                model.FrontChannelLogoutUri,
                model.FrontChannelLogoutSessionRequired ?? false);
        }

        return clientInfo;
    }
}
