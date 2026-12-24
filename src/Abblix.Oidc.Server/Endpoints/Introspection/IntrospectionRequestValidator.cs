// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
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
public partial class IntrospectionRequestValidator(
	ILogger<IntrospectionRequestValidator> logger,
	IClientAuthenticator clientAuthenticator,
	IAuthServiceJwtValidator jwtValidator) : IIntrospectionRequestValidator
{
	private readonly IAuthServiceJwtReader _jwtReader = WholeTokenReader.Of(jwtValidator);

	/// <summary>
	/// Validates the introspection request properties and authenticates a client that initiated the request.
	/// </summary>
	/// <param name="introspectionRequest">The introspection request to validate. It includes the token and client information for validation.</param>
	/// <param name="clientRequest">Additional client request information for contextual validation.</param>
	/// <returns>
	/// A task representing the asynchronous validation operation. The task result contains the
	/// <see cref="Result{ValidIntrospectionRequest, AuthError}"/> which indicates whether the request is valid or contains errors.
	/// </returns>
	public async Task<Result<ValidIntrospectionRequest, OidcError>> ValidateAsync(
		IntrospectionRequest introspectionRequest,
		ClientRequest clientRequest)
	{
		var clientInfo = await clientAuthenticator.TryAuthenticateClientAsync(clientRequest);
		if (clientInfo == null)
		{
			return new OidcError(ErrorCodes.InvalidClient, "The client is not authorized");
		}

		// RFC 7662 §2.1: the introspection endpoint MUST require some form of authorization to
		// prevent token scanning. A public client (auth method "none") presents only its client_id,
		// which is not a credential - reject it even though "none" is valid at the token endpoint.
		if (clientInfo.TokenEndpointAuthMethod == ClientAuthenticationMethods.None)
		{
			LogPublicClientRejected(clientInfo.ClientId);
			return new OidcError(ErrorCodes.InvalidClient, "The client is not authorized");
		}

		// The audience is deliberately not required to name this server. Introspection reports on a token, it
		// does not consume one, so RFC 9068 Section 4, which binds the resource server that reads a token, does
		// not apply here. Requiring it would report every token minted for a resource indicator as inactive,
		// telling the caller a token it holds was never issued.
		//
		// RFC 7662 Section 4 lists what the authorization server must check instead - expiry, not-before,
		// revocation, signature - and adds a conditional fifth: "If the token can be used only at certain
		// resource servers, the authorization server MUST determine whether or not the token can be used at
		// the resource server making the introspection call." Answering that needs the caller's identity as a
		// resource server, which the endpoint has no way to learn: it authenticates a client, and Section 4
		// notes that a piece of software acting as both "MAY reuse the same credentials", so a client
		// identifier does not say which resource is asking. The same section closes the list with "it is up to
		// the authorization server to determine which of these checks (and any other checks) apply".
		var authentic = await _jwtReader.ReadAuthenticAsync(
			introspectionRequest.Token,
			JwtTypes.IntrospectableTokens,
			ServiceTokenValidation.AnyAudience);

		if (!authentic.TryGetSuccess(out var token))
			return Inactive(introspectionRequest, clientInfo, authentic.GetFailure());

		// Without cross-client permission only the owner may introspect; decided before the records are read, as
		// reading them revokes the grant of a superseded refresh token.
		if (!clientInfo.AllowCrossClientIntrospection && !token.BelongsTo(clientInfo.ClientId))
			return ValidIntrospectionRequest.InvalidToken(introspectionRequest, clientInfo);

		var recorded = await _jwtReader.ReadRecordsAsync(token, ServiceTokenValidation.AnyAudience);
		if (!recorded.TryGetSuccess(out var valid))
			return Inactive(introspectionRequest, clientInfo, recorded.GetFailure());

		return new ValidIntrospectionRequest(introspectionRequest, clientInfo, valid);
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
}
