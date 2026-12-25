// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Mvc.Controllers;
using Abblix.Oidc.Server.Mvc.Features.EndpointResolving;
using Abblix.Oidc.Server.Mvc.Formatters.Interfaces;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using EndpointResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;
using ModelResponse = Abblix.Oidc.Server.Model.ConfigurationResponse;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Formats OpenID Connect configuration responses by enriching them with resolved MVC endpoint URLs.
/// </summary>
public class ConfigurationResponseFormatter(
	IOptionsSnapshot<OidcOptions> options,
	IEndpointResolver endpointResolver,
	ISignedMetadataProvider signedMetadataProvider) : IConfigurationResponseFormatter
{
	/// <summary>
	/// Formats the configuration response by mapping metadata and adding endpoint URLs.
	/// </summary>
	/// <param name="response">Framework-agnostic configuration response with metadata.</param>
	/// <returns>An action result with the MVC-enriched configuration response including URLs.</returns>
	public async Task<ActionResult<ModelResponse>> FormatResponseAsync(EndpointResponse response)
	{
		var mvcResponse = new ModelResponse
		{
			Issuer = response.Issuer,

			JwksUri = Resolve<DiscoveryController>(nameof(DiscoveryController.KeysAsync), OidcEndpoints.Keys),

			AuthorizationEndpoint = Resolve<AuthenticationController>(nameof(AuthenticationController.AuthorizeAsync), OidcEndpoints.Authorize),
			UserInfoEndpoint = Resolve<AuthenticationController>(nameof(AuthenticationController.UserInfoAsync), OidcEndpoints.UserInfo),
			EndSessionEndpoint = Resolve<AuthenticationController>(nameof(AuthenticationController.EndSessionAsync), OidcEndpoints.EndSession),
			CheckSessionIframe = Resolve<AuthenticationController>(nameof(AuthenticationController.CheckSessionAsync), OidcEndpoints.CheckSession),
			PushedAuthorizationRequestEndpoint = Resolve<AuthenticationController>(nameof(AuthenticationController.PushAuthorizeAsync), OidcEndpoints.PushedAuthorizationRequest),

			TokenEndpoint = Resolve<TokenController>(nameof(TokenController.TokenAsync), OidcEndpoints.Token),
			RevocationEndpoint = Resolve<TokenController>(nameof(TokenController.RevocationAsync), OidcEndpoints.Revocation),
			IntrospectionEndpoint = Resolve<TokenController>(nameof(TokenController.IntrospectionAsync), OidcEndpoints.Introspection),

			RegistrationEndpoint = Resolve<ClientManagementController>(nameof(ClientManagementController.RegisterClientAsync), OidcEndpoints.RegisterClient),

			BackChannelAuthenticationEndpoint = Resolve<AuthenticationController>(nameof(AuthenticationController.BackChannelAuthenticationAsync), OidcEndpoints.BackChannelAuthentication),

			DeviceAuthorizationEndpoint = Resolve<AuthenticationController>(nameof(AuthenticationController.DeviceAuthorizationAsync), OidcEndpoints.DeviceAuthorization),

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
		};

		mvcResponse = MtlsEndpointAliasing.WithMtlsAliases(mvcResponse, options.Value.Discovery);

		if (options.Value.Discovery.SignedMetadata)
		{
			mvcResponse = mvcResponse with { SignedMetadata = await signedMetadataProvider.SignAsync(mvcResponse) };
		}

		return mvcResponse;
	}

	/// <summary>
	/// Resolves the absolute URL for a controller action if endpoint path discovery is enabled and the endpoint is active.
	/// </summary>
	/// <typeparam name="T">The controller type containing the action method.</typeparam>
	/// <param name="actionName">The name of the action method to resolve.</param>
	/// <param name="enablingFlag">The endpoint flag that must be enabled for the URL to be resolved.</param>
	/// <returns>The absolute URI to the endpoint if discovery and endpoint are enabled; otherwise, null.</returns>
	private Uri? Resolve<T>(string actionName, OidcEndpoints enablingFlag) where T : ControllerBase
	{
		return options.Value.Discovery.AllowEndpointPathsDiscovery &&
		       options.Value.EnabledEndpoints.HasFlag(enablingFlag)
			? endpointResolver.Resolve(MvcUtils.NameOf<T>(), MvcUtils.TrimAsync(actionName))
			: null;
	}
}
