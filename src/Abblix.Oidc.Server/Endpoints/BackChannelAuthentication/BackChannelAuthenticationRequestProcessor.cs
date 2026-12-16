// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Options;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;


namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;

/// <summary>
/// Handles the processing of backchannel authentication requests in an OAuth 2.0/OpenID Connect context.
/// This class is responsible for managing the lifecycle of a backchannel authentication request,
/// from initiating the user's authentication on their device to storing the request for status polling.
/// It ensures that the client is authorized, user-device authentication is initiated, and the request's status
/// is properly stored and can be queried during the authentication process.
/// The class coordinates various services like authentication storage, options configuration and user-device
/// interaction, ensuring a seamless backchannel authentication flow.
/// </summary>
/// <param name="storage">Service for storing and retrieving backchannel authentication requests.</param>
/// <param name="options">Configuration options related to backchannel authentication.</param>
/// <param name="userDeviceAuthenticationHandler">Handler for initiating authentication on the user's device.</param>
/// <param name="timeProvider">Time provider for managing authentication request expiration.</param>
/// <param name="subjectTypeConverter">
/// Seals a session's subject the way the requesting client sees it, so the session the host authenticated can
/// be compared against the end user an <c>id_token_hint</c> named.
/// </param>
public class BackChannelAuthenticationRequestProcessor(
	IBackChannelRequestStorage storage,
	IOptionsSnapshot<OidcOptions> options,
	IUserDeviceAuthenticationHandler userDeviceAuthenticationHandler,
	TimeProvider timeProvider,
	ISubjectTypeConverter subjectTypeConverter) : IBackChannelAuthenticationRequestProcessor
{
	/// <inheritdoc />
	/// <summary>
	/// Orchestrates the processing of a valid backchannel authentication request.
	/// This method coordinates between client validation, initiating user-device authentication,
	/// and persisting the authentication request for further polling.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="request">
	/// The validated backchannel authentication request containing details such as client info, scope, and resources.
	/// </param>
	/// <returns>A task that represents the result of processing the backchannel authentication request, returning
	/// a <see cref="Result{BackChannelAuthenticationSuccess, AuthError}"/>.</returns>
	public async Task<Result<BackChannelAuthenticationSuccess, OidcError>> ProcessAsync(TenantDefinition tenant, ValidBackChannelAuthenticationRequest request)
	{

		// Read before the handler sees the request: a host seam holding it may narrow it in place, erasing whom it
		// named and what it asked for, which completion is checked against.
		var namedSubjects = NamedSubjects(request);
		var requestedDetails = request.AuthorizationDetails is { } asRequested
			? (JsonArray)asRequested.DeepClone()
			: null;
		ScopeDefinition[] requestedScope = [..request.Scope];
		ResourceDefinition[] requestedResources = [..request.Resources];
		var requestedClaims = request.Model.Claims is { } claims
			? JsonSerializer.Deserialize<RequestedClaims>(JsonSerializer.Serialize(claims))
			: null;

		// Read from the request itself, so a host building the request some other way records the same requirement.
		var requiredLevels = request.Model.Claims.RequiredAuthContextClassRefs()
			.Match<string[]?>(levels => levels, _ => null);

		var authResult = await userDeviceAuthenticationHandler.InitiateAuthenticationAsync(tenant, request);
		if (authResult.TryGetFailure(out var error))
		{
			return error.Error switch
			{
				ErrorCodes.UnauthorizedClient
					=> new BackChannelAuthenticationUnauthorized(ErrorCodes.AccessDenied, error.ErrorDescription),

				ErrorCodes.AccessDenied
					=> new BackChannelAuthenticationForbidden(ErrorCodes.AccessDenied, error.ErrorDescription),

				_ => error,
			};
		}

		var authSession = authResult.GetSuccess();

		// OpenID Connect Core 1.0 section 3.1.2.2: no token for another user than the hint or claims name, and both
		// bind. The server compares, as only it holds the pairwise settings.

		// Checked now too: the session names whom the handler will reach, so a wrong target is refused before any
		// notification. Whoever answers is judged at completion.
		if (namedSubjects is { } accepted &&
			!subjectTypeConverter.Names(tenant, authSession, accepted, request.ClientInfo))
		{
			// CIBA Core 1.0 section 13: access_denied, as this server denies; unknown_user_id would claim the hint could
			// not be resolved, and it was.
			return new BackChannelAuthenticationForbidden(
				ErrorCodes.AccessDenied,
				"The authenticated end user is not the one the request named");
		}

		var authContext = new AuthorizationContext(
			request.ClientInfo.ClientId,
			requestedScope,
			requestedResources,
			requestedClaims)
		{
			// RFC 9396 section 3: authorization_details carry onto the grant byte-exact.
			AuthorizationDetails = requestedDetails,

			// The request as the client sent it, which the scope validator served with the default without
			// rewriting; one naming only an ignored offline_access names none
			ClientNamedNoScope = request.ClientInfo.ReceivableScope(request.Model.Scope).Length == 0,
		};

		var authorizedGrant = new AuthorizedGrant(authSession, authContext);

		var pollingInterval = options.Value.BackChannelAuthentication.PollingInterval;

		var expiresAt = timeProvider.GetUtcNow() + request.ExpiresIn;

		var backChannelRequest = new BackChannelAuthenticationRequest(authorizedGrant, expiresAt)
		{
			Status = BackChannelAuthenticationStatus.Pending,

			// Completion judges whoever answers against these: a host may replace the session on the stored request before
			// completing it.
			RequestedSubjects = namedSubjects,

			// What completion judges the end user's level against. The grant carries the same claims, and the
			// host replaces the grant's context when the end user approves part of the request.
			RequiredAuthContextClassRefs = requiredLevels,

			// A CLONE, so an in-memory store cannot share the grant's array with this baseline. EMPTY, not null, so it
			// differs from a request stored by a build without this field, which must not be denied.
			RequestedAuthorizationDetails = requestedDetails is { } requested
				? (JsonArray)requested.DeepClone()
				: [],

			ClientNotificationEndpoint = request.ClientInfo.BackChannelClientNotificationEndpoint,
			ClientNotificationToken = request.Model.ClientNotificationToken,
		};

		// Kept past expiry so a late poll gets expired_token, not invalid_grant (CIBA Core 1.0 section 11); a ping
		// client may poll long after a short expiry.
		var authenticationRequestId = await storage.StoreAsync(
			tenant, backChannelRequest, request.ExpiresIn + options.Value.BackChannelAuthentication.MaximumExpiry);

		return new BackChannelAuthenticationSuccess
		{
			AuthenticationRequestId = authenticationRequestId,
			ExpiresIn = request.ExpiresIn,
			Interval = pollingInterval,
		};
	}

	/// <summary>
	/// The end users this request will accept, by either parameter that can name one, or <c>null</c> when it
	/// named nobody in particular. An empty array accepts nobody.
	/// </summary>
	/// <remarks>
	/// OpenID Connect Core 1.0 Section 3.1.2.2 makes <c>id_token_hint</c> and a <c>claims</c> request for a
	/// specific <c>sub</c> two ways of stating one requirement, so a request carrying both states both, and
	/// what survives is their intersection - possibly nothing, which is the guaranteed mismatch Section 5.5.1
	/// already prescribes an outcome for.
	/// <para>
	/// A <c>claims</c> qualifier that is malformed, or that no end user can satisfy, cannot be reported from
	/// here, because this runs after the request was validated; the validator pipeline refuses either one
	/// before anything reaches this method, so a failure arriving here would mean the pipeline had changed
	/// underneath it. Treated as naming nobody, which refuses rather than admits.
	/// </para>
	/// </remarks>
	private static string[]? NamedSubjects(ValidBackChannelAuthenticationRequest request)
	{
		var hinted = request.IdToken?.Payload.Subject is { Length: > 0 } named ? new[] { named } : null;

		var requested = request.Model.Claims.RequestedSubjects();
		var accepted = requested.Match<string[]?>(
			subjects => subjects.Length > 0 ? subjects : null,
			_ => []);

		return (hinted, accepted) switch
		{
			(null, var only) => only,
			({ } one, null) => one,
			({ } one, { } many) => one.Intersect(many, StringComparer.Ordinal).ToArray(),
		};
	}
}
