// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Jwt;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// Handles the JWT Bearer grant type per RFC 7523, allowing clients to exchange a JWT assertion
/// for an access token. This grant type is used when a client has obtained a JWT from a trusted
/// identity provider and wants to exchange it for an access token at this authorization server.
/// </summary>
/// <remarks>
/// The JWT Bearer grant type is specified in RFC 7523 and is commonly used in scenarios such as:
/// - Service-to-service authentication with pre-existing trust relationships
/// - Token exchange between federated identity providers
/// - API-to-API communication where the calling service has a JWT from an identity provider
/// - Single sign-on (SSO) across different domains or organizations
///
/// The JWT assertion must contain specific claims per RFC 7523 Section 3:
/// - iss (issuer): Identifies the principal that issued the JWT
/// - sub (subject): Identifies the principal that is the subject of the JWT
/// - aud (audience): Identifies the recipients that the JWT is intended for (must include this authorization server)
/// - exp (expiration time): Identifies the expiration time on or after which the JWT MUST NOT be accepted
/// - jti (JWT ID): Optional per RFC 7523 Section 3, which lets the authorization server keep
///   the set of used values and refuse a repeat
///
/// The authorization server validates the JWT signature, claims, and ensures the issuer is trusted
/// before issuing an access token.
/// </remarks>
/// <param name="jwtValidator">Validates JWT assertions including signature verification and claims validation.</param>
/// <param name="issuerProvider">Provides the trusted issuers, their keys and the JWT Bearer settings.</param>
/// <param name="requestInfoProvider">Names the address a granted request came from, for the record of the grant.</param>
/// <param name="grantFactory">Creates the grant of an accepted assertion.</param>
/// <param name="assertionPolicy">Holds a verified assertion to the deployment's and the issuer's policy: expiry,
/// algorithm, token type, age, jti and scopes, and names the parameters its signature is verified with.</param>
/// <param name="logger">Logger for recording JWT Bearer grant validation events and errors.</param>
public partial class JwtBearerGrantHandler(
	ILogger<JwtBearerGrantHandler> logger,
	ProfiledJwtValidator jwtValidator,
	IJwtBearerIssuerProvider issuerProvider,
	IRequestInfoProvider requestInfoProvider,
	GuardedJwtBearerGrantFactory grantFactory,
	JwtBearerAssertionPolicy assertionPolicy) : IAuthorizationGrantHandler
{
	/// <summary>
	/// The handler whose sessions are not remembered as opened by an assertion, so the host is asked about their
	/// subjects when the tokens are refreshed or exchanged.
	/// </summary>
	/// <param name="logger">Logger for recording JWT Bearer grant validation events and errors.</param>
	/// <param name="jwtValidator">Validates JWT assertions including signature verification and claims validation.</param>
	/// <param name="issuerProvider">Provides the trusted issuers, their keys and the JWT Bearer settings.</param>
	/// <param name="requestInfoProvider">Names the address a granted request came from, for the record of the grant.</param>
	/// <param name="sessionIdGenerator">Generates unique session identifiers for authentication sessions.</param>
	/// <param name="timeProvider">Provides access to the current time for session timestamps.</param>
	/// <param name="assertionPolicy">Holds a verified assertion to the deployment's and the issuer's policy.</param>
	public JwtBearerGrantHandler(
		ILogger<JwtBearerGrantHandler> logger,
		ProfiledJwtValidator jwtValidator,
		IJwtBearerIssuerProvider issuerProvider,
		IRequestInfoProvider requestInfoProvider,
		ISessionIdGenerator sessionIdGenerator,
		TimeProvider timeProvider,
		JwtBearerAssertionPolicy assertionPolicy)
		: this(
			logger,
			jwtValidator,
			issuerProvider,
			requestInfoProvider,
			new GuardedJwtBearerGrantFactory(new JwtBearerGrantFactory(sessionIdGenerator, timeProvider)),
			assertionPolicy)
	{
	}

	/// <summary>
	/// Specifies the grant type that this handler supports, which is the JWT Bearer grant type.
	/// </summary>
	public IEnumerable<string> GrantTypesSupported
	{
		get { yield return GrantTypes.JwtBearer; }
	}

	/// <summary>
	/// Asynchronously processes the token request using the JWT Bearer grant type.
	/// Validates the JWT assertion and, if valid, issues an access token.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="request">The token request containing the JWT assertion and requested scope.</param>
	/// <param name="clientInfo">Information about the authenticated client making the request.</param>
	/// <returns>
	/// A task that completes with either an authorized grant containing the user session and context,
	/// or an error indicating why the JWT assertion was rejected.
	/// </returns>
	/// <param name="clients">The clients of the request being served, where a client a presented token names
	/// is looked up.</param>
	/// <param name="cancellationToken">Abandons the operation when the caller stops waiting.</param>
	public Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(
		TenantDefinition tenant,
		TokenRequest request,
		ClientInfo clientInfo,
		IClientInfoProvider clients,
		CancellationToken cancellationToken)
	{
		return ValidateAssertionParameter(request, clientInfo)
			.BindAsync(assertion => ValidateJwtAsync(tenant, assertion, clientInfo))
			.BindAsync(jwt => ValidateSubjectAsync(tenant, jwt, clientInfo))
			.Bind(ctx => assertionPolicy.ValidateExpiration(ctx, clientInfo))
			.Bind(ctx => assertionPolicy.ValidateAlgorithm(ctx, clientInfo))
			.Bind(ctx => assertionPolicy.ValidateTokenType(ctx, clientInfo))
			.Bind(ctx => assertionPolicy.ValidateJwtAge(tenant, ctx, clientInfo))
			.Bind(ctx => assertionPolicy.ValidateJwtId(ctx, clientInfo))
			.Bind(ctx => assertionPolicy.ValidateScopes(ctx, request.Scope))
			.BindAsync(ctx => CreateAuthorizedGrantAsync(tenant, ctx, request, clientInfo, cancellationToken));
	}

	/// <summary>
	/// Validates that the assertion parameter is present and within size limits.
	/// </summary>
	private Result<string, OidcError> ValidateAssertionParameter(TokenRequest request, ClientInfo clientInfo)
	{
		var options = issuerProvider.Options;

		if (string.IsNullOrWhiteSpace(request.Assertion))
		{
			LogMissingAssertion(clientInfo.ClientId);
			return ErrorFactory.MissingParameter(TokenRequest.Parameters.Assertion);
		}

		if (request.Assertion.Length > options.MaxJwtSize)
		{
			LogAssertionTooLarge(request.Assertion.Length, options.MaxJwtSize, clientInfo.ClientId);
			return new OidcError(ErrorCodes.InvalidGrant,
				$"The JWT assertion exceeds maximum allowed size of {options.MaxJwtSize} characters");
		}

		return request.Assertion;
	}

	/// <summary>
	/// Validates the JWT signature, lifetime, issuer, and audience claims.
	/// </summary>
	private async Task<Result<JsonWebToken, OidcError>> ValidateJwtAsync(TenantDefinition tenant, [Credential] string assertion, ClientInfo clientInfo)
	{
		var validationResult = await jwtValidator.ValidateAsync(
			SecurityProfileRequirements.For(tenant, clientInfo),
			assertion,
			assertionPolicy.ParametersFor(tenant, clientInfo));

		return validationResult.MapFailure(failure =>
		{
			var (error, errorDescription) = failure;

			LogValidationFailed(clientInfo.ClientId, error, errorDescription);

			return new OidcError(ErrorCodes.InvalidGrant, "The JWT assertion is invalid or has expired");
		});
	}

	/// <summary>
	/// Validates the subject claim is present and retrieves trusted issuer configuration.
	/// </summary>
	private async Task<Result<JwtBearerValidationContext, OidcError>> ValidateSubjectAsync(
		TenantDefinition tenant, JsonWebToken jwt, ClientInfo clientInfo)
	{
		var subject = jwt.Payload.Subject;
		if (string.IsNullOrWhiteSpace(subject))
		{
			LogMissingSubject(clientInfo.ClientId);
			return new OidcError(ErrorCodes.InvalidGrant, "The JWT assertion must contain a 'sub' (subject) claim");
		}

		var issuer = jwt.Payload.Issuer ?? "unknown";
		var trustedIssuer = await issuerProvider.GetTrustedIssuerAsync(tenant, issuer);

		return new JwtBearerValidationContext(jwt, subject, issuer, trustedIssuer);
	}

	/// <summary>
	/// Creates the authorized grant after successful validation.
	/// </summary>
	private async Task<Result<AuthorizedGrant, OidcError>> CreateAuthorizedGrantAsync(
		TenantDefinition tenant,
		JwtBearerValidationContext ctx,
		TokenRequest request,
		ClientInfo clientInfo,
		CancellationToken cancellationToken)
	{
		var created = await grantFactory.CreateAsync(tenant, ctx, request, clientInfo, cancellationToken);
		if (created.TryGetSuccess(out _))
		{
			LogGrantSucceeded(
				clientInfo.ClientId, ctx.Subject, ctx.Issuer, ctx.Jwt.Payload.JwtId ?? "none",
				ctx.Jwt.Header.KeyId ?? "none", requestInfoProvider.RemoteIpAddress);
		}

		return created;
	}
}
