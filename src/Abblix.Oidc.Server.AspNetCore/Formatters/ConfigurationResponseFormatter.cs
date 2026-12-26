// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Options;
using EndpointResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;
using ModelResponse = Abblix.Oidc.Server.Model.ConfigurationResponse;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Formats OpenID Connect configuration responses by enriching them with resolved endpoint URLs.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="options">The server options naming the enabled endpoints and the discovery settings.</param>
/// <param name="resolveEndpoint">Resolves the path an endpoint is served at.</param>
/// <param name="signedMetadataProvider">Signs the document when signed metadata is enabled.</param>
/// <param name="tenantAccessor">The tenant the document describes.</param>
internal sealed class ConfigurationResponseFormatter<TResult>(
    IResultFactory<TResult> results,
    IOptionsSnapshot<OidcOptions> options,
    Func<OidcEndpoints, Uri?> resolveEndpoint,
    ISignedMetadataProvider signedMetadataProvider,
    ITenantAccessor tenantAccessor)
    : IConfigurationResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Formats the configuration response by mapping metadata and adding endpoint URLs.
    /// </summary>
    /// <param name="response">Framework-agnostic configuration response with metadata.</param>
    /// <returns>A result with the enriched configuration response including URLs.</returns>
    public async Task<TResult> FormatResponseAsync(EndpointResponse response)
    {
        var tokenEndpoint = Resolve(OidcEndpoints.Token);
        var revocationEndpoint = Resolve(OidcEndpoints.Revocation);
        var introspectionEndpoint = Resolve(OidcEndpoints.Introspection);
        var userInfoEndpoint = Resolve(OidcEndpoints.UserInfo);

        var document = new ModelResponse
        {
            Issuer = tenantAccessor.CurrentTenant().IssuerAsWritten(),

            JwksUri = Resolve(OidcEndpoints.Keys),

            AuthorizationEndpoint = Resolve(OidcEndpoints.Authorize),
            UserInfoEndpoint = userInfoEndpoint,
            EndSessionEndpoint = Resolve(OidcEndpoints.EndSession),
            CheckSessionIframe = Resolve(OidcEndpoints.CheckSession),
            PushedAuthorizationRequestEndpoint = Resolve(OidcEndpoints.PushedAuthorizationRequest),

            TokenEndpoint = tokenEndpoint,
            RevocationEndpoint = revocationEndpoint,
            IntrospectionEndpoint = introspectionEndpoint,

            RegistrationEndpoint = Resolve(OidcEndpoints.RegisterClient),

            BackChannelAuthenticationEndpoint = Resolve(OidcEndpoints.BackChannelAuthentication),

            DeviceAuthorizationEndpoint = Resolve(OidcEndpoints.DeviceAuthorization),

            FrontChannelLogoutSupported = response.FrontChannelLogoutSupported,
            FrontChannelLogoutSessionSupported = response.FrontChannelLogoutSessionSupported,
            BackChannelLogoutSupported = response.BackChannelLogoutSupported,
            BackChannelLogoutSessionSupported = response.BackChannelLogoutSessionSupported,

            ClaimsParameterSupported = response.ClaimsParameterSupported,

            ScopesSupported = response.ScopesSupported,
            ClaimsSupported = response.ClaimsSupported,

            GrantTypesSupported = response.GrantTypesSupported,
            ResponseTypesSupported = response.ResponseTypesSupported,
            ResponseModesSupported = response.ResponseModesSupported,

            TokenEndpointAuthMethodsSupported = response.TokenEndpointAuthMethodsSupported,
            TokenEndpointAuthSigningAlgValuesSupported = response.TokenEndpointAuthSigningAlgValuesSupported,
            RevocationEndpointAuthMethodsSupported = response.RevocationEndpointAuthMethodsSupported,
            RevocationEndpointAuthSigningAlgValuesSupported = response.RevocationEndpointAuthSigningAlgValuesSupported,
            IntrospectionEndpointAuthMethodsSupported = response.IntrospectionEndpointAuthMethodsSupported,
            IntrospectionEndpointAuthSigningAlgValuesSupported =
                response.IntrospectionEndpointAuthSigningAlgValuesSupported,
            TlsClientCertificateBoundAccessTokens = response.TlsClientCertificateBoundAccessTokens,

            IdTokenSigningAlgValuesSupported = response.IdTokenSigningAlgValuesSupported,
            SubjectTypesSupported = response.SubjectTypesSupported,
            CodeChallengeMethodsSupported = response.CodeChallengeMethodsSupported,
            PromptValuesSupported = response.PromptValuesSupported,

            RequestParameterSupported = response.RequestParameterSupported,
            RequestObjectSigningAlgValuesSupported = response.RequestObjectSigningAlgValuesSupported,
            RequestObjectEncryptionAlgValuesSupported = response.RequestObjectEncryptionAlgValuesSupported,
            RequestObjectEncryptionEncValuesSupported = response.RequestObjectEncryptionEncValuesSupported,
            AuthorizationSigningAlgValuesSupported = response.AuthorizationSigningAlgValuesSupported,
            AuthorizationEncryptionAlgValuesSupported = response.AuthorizationEncryptionAlgValuesSupported,
            AuthorizationEncryptionEncValuesSupported = response.AuthorizationEncryptionEncValuesSupported,

            IntrospectionSigningAlgValuesSupported = response.IntrospectionSigningAlgValuesSupported,
            IntrospectionEncryptionAlgValuesSupported = response.IntrospectionEncryptionAlgValuesSupported,
            IntrospectionEncryptionEncValuesSupported = response.IntrospectionEncryptionEncValuesSupported,

            RequirePushedAuthorizationRequests = response.RequirePushedAuthorizationRequests,
            RequireSignedRequestObject = response.RequireSignedRequestObject,

            UserInfoSigningAlgValuesSupported = response.UserInfoSigningAlgValuesSupported,
            DpopSigningAlgValuesSupported = response.DpopSigningAlgValuesSupported,

            BackChannelTokenDeliveryModesSupported = response.BackChannelTokenDeliveryModesSupported,
            BackChannelAuthenticationRequestSigningAlgValuesSupported = response.BackChannelAuthenticationRequestSigningAlgValuesSupported,
            BackChannelUserCodeParameterSupported = response.BackChannelUserCodeParameterSupported,

            AcrValuesSupported = response.AcrValuesSupported,

            AuthorizationResponseIssParameterSupported = response.AuthorizationResponseIssParameterSupported,

            AuthorizationDetailsTypesSupported = response.AuthorizationDetailsTypesSupported,
#pragma warning disable ABX9001 // The flag of the experimental Client ID Metadata Documents, copied onto the wire
            ClientIdMetadataDocumentSupported = response.ClientIdMetadataDocumentSupported,
#pragma warning restore ABX9001
        };

        document = MtlsEndpointAliasing.WithMtlsAliases(document, tenantAccessor.CurrentTenant());

        if (options.Value.Discovery.SignedMetadata)
        {
            document = document with { SignedMetadata = await signedMetadataProvider.SignAsync(tenantAccessor.CurrentTenant(), document) };
        }

        return results.Object(document);
    }

    /// <summary>
    /// Resolves the absolute URL of an endpoint if endpoint path discovery is enabled and the endpoint is active,
    /// its address taken from <see cref="TenantEndpointAddresses.Published"/>.
    /// </summary>
    /// <param name="endpoint">The endpoint flag that must be enabled for the URL to be resolved.</param>
    /// <returns>The absolute URI to the endpoint if discovery and endpoint are enabled; otherwise, null.</returns>
    private Uri? Resolve(OidcEndpoints endpoint)
    {
        return options.Value.Discovery.AllowEndpointPathsDiscovery &&
               options.Value.EnabledEndpoints.HasFlag(endpoint)
            && resolveEndpoint(endpoint) is { } resolved
            ? tenantAccessor.CurrentTenant().Published(resolved)
            : null;
    }
}
