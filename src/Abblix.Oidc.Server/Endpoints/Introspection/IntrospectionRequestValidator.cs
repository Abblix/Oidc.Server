// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.RateLimiting;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Validation;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;


namespace Abblix.Oidc.Server.Endpoints.Introspection;

/// <summary>
/// Validates the introspection request properties and authenticates a client that initiated the request.
/// </summary>
/// <remarks>
/// This class performs validation of introspection requests and client authentication.
/// It ensures that the request is authorized and the provided token is valid for the client.
/// The validation process includes checking the authenticity of the client and the integrity of the token.
/// It leverages a client request authenticator for client authentication and a JWT validator for token validation.
/// </remarks>
/// <param name="logger">The logger for logging activities within the validator.</param>
/// <param name="clientAuthenticator">The client request authenticator to authenticate the client.</param>
/// <param name="jwtValidator">Reads the token: first that it is authentic, then, once the caller is found entitled
/// to it, what is recorded about it.</param>
/// <param name="rateLimiter">
/// The budget of introspection requests one client gets, spent once the caller is known to be that client.
/// </param>
/// <param name="clientInfoProvider">The client store, asked through a lookup made for each request.</param>
public partial class IntrospectionRequestValidator(
	ILogger<IntrospectionRequestValidator> logger,
	IClientAuthenticator clientAuthenticator,
	IClientInfoProvider clientInfoProvider,
	IAuthServiceJwtReader jwtValidator,
	[FromKeyedServices(CallerRateLimiters.Introspection)]
	PartitionedRateLimiter<(string ClientId, string? Source)> rateLimiter)
	: IIntrospectionRequestValidator
{
	/// <summary>
	/// Validates the introspection request properties and authenticates a client that initiated the request.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="introspectionRequest">The introspection request to validate. It includes the token and client information for validation.</param>
	/// <param name="clientRequest">Additional client request information for contextual validation.</param>
	/// <returns>
	/// A task representing the asynchronous validation operation. The task result contains the
	/// <see cref="Result{ValidIntrospectionRequest, AuthError}"/> which indicates whether the request is valid or contains errors.
	/// </returns>
	public async Task<Result<ValidIntrospectionRequest, OidcError>> ValidateAsync(
		TenantDefinition tenant,
		IntrospectionRequest introspectionRequest,
		ClientRequest clientRequest)
	{
		// RFC 6749 section 5.2: two credentials are invalid_request, decided before the authenticator would count a
		// failed attempt.
		if (clientRequest.HasMoreThanOneAuthorizationHeader)
			return ErrorFactory.MoreThanOneAuthorizationHeader;

		// One client lookup per request. A client not to be had for now answers 503, not active=false
		// (draft-ietf-oauth-client-id-metadata-document-03 section 6.1); RFC 7662 names no answer, so our choice.
		var clients = new RequestScopedClientInfoProvider(clientInfoProvider);
		var authenticated = await clientAuthenticator.TryAuthenticateClientAsync(tenant, clientRequest, clients);
		if (!authenticated.TryGetSuccess(out var clientInfo))
			return clients.RefusalOf(RefusalOf(clientRequest, authenticated.GetFailure()));

		// RFC 7662 section 2.1 requires authorization against token scanning; a public client's id is no credential.
		if (!IntrospectionCallers.Admit(clientInfo.TokenEndpointAuthMethod))
		{
			LogPublicClientRejected(clientInfo.ClientId);
			return new UnauthenticatedCallerError("The client is not authorized");
		}

		// Charged after authentication and before the signature verification a looping client would spend; no source
		// key, as public clients are refused above.
		using var lease = rateLimiter.AttemptAcquire((clientInfo.ClientId, null));
		if (!lease.IsAcquired)
		{
			LogCallerRateLimited(clientInfo.ClientId);
			return new TooManyRequestsError(
				"Too many introspection requests from this client",
				lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter) ? retryAfter : null,
				CallerRateLimiters.Introspection);
		}

		// Audience is not checked: RFC 9068 section 4 binds consumers, and the endpoint knows a client, not which
		// resource server calls (RFC 7662 section 4), so resource tokens would read as inactive.
		var authentic = await jwtValidator.ReadAuthenticAsync(
			tenant, clientInfo, clients, introspectionRequest.Token,
			JwtTypes.IntrospectableTokens,
			ServiceTokenValidation.AnyAudience);

		if (!authentic.TryGetSuccess(out var token))
			return Inactive(introspectionRequest, clientInfo, authentic.GetFailure());

		// Without cross-client permission only the owner may introspect; decided before the records are read, as
		// reading them revokes the grant of a superseded refresh token.
		if (!clientInfo.AllowCrossClientIntrospection && !token.BelongsTo(clientInfo.ClientId))
			return ValidIntrospectionRequest.InvalidToken(introspectionRequest, clientInfo);

		// Records are judged by the token's client, so one not to be had fails here; until now an inauthentic or
		// foreign token is inactive whatever its client says.
		var recorded = await jwtValidator.ReadRecordsAsync(tenant, clients, token, ServiceTokenValidation.AnyAudience);
		if (!recorded.TryGetSuccess(out var valid))
			return clients.AnswerOf(Inactive(introspectionRequest, clientInfo, recorded.GetFailure()));

		return new ValidIntrospectionRequest(
			introspectionRequest, clientInfo, valid, await TokenClientAsync(tenant, clients, valid, clientInfo));
	}

	/// <summary>
	/// The client <paramref name="token"/> was issued to, where it is not the caller and is found; null otherwise.
	/// </summary>
	private static async Task<ClientInfo?> TokenClientAsync(
		TenantDefinition tenant,
		IClientInfoProvider clients,
		JsonWebToken token,
		ClientInfo caller)
	{
		if (token.Payload.ClientId is not { } clientId || clientId == caller.ClientId)
			return null;

		return (await clients.FindClientAsync(tenant, clientId)).TryGetSuccess(out var client) ? client : null;
	}

	/// <summary>
	/// The answer to a request naming a token that was not read, which RFC 7662 Section 2.2 reports as inactive.
	/// </summary>
	private ValidIntrospectionRequest Inactive(
		IntrospectionRequest introspectionRequest,
		ClientInfo clientInfo,
		JwtValidationError error)
	{
		LogInvalidJwt(Sanitized.Value(error));
		return ValidIntrospectionRequest.InvalidToken(introspectionRequest, clientInfo);
	}

	/// <summary>
	/// The answer to a caller the authenticator did not authenticate, by why it did not.
	/// </summary>
	private static OidcError RefusalOf(ClientRequest clientRequest, OidcError failure) => failure switch
	{
		// RFC 6749 section 5.2 names a request that "utilizes more than one mechanism for authenticating the client"
		// an invalid_request, not a failed authentication
		MoreThanOneClientAuthenticationMethodError => failure,

		// RFC 9701 section 5: a request in which no authenticator found a credential is refused with 400.
		UnauthenticatedCallerError => failure,

		// RFC 7662 section 2.3: a credential presented and invalid is answered 401, as RFC 6749 section 5.2 has it
		_ => BasicChallenge.InvalidClient(clientRequest, "The client is not authorized"),
	};
}
