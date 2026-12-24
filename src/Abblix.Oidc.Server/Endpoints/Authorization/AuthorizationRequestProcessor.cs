// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using AuthorizationResponse = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Processes authorization requests by coordinating with various services like authentication,
/// consent, and token issuance. This class handles the logic of determining the appropriate
/// response to an authorization request based on the request's parameters and the current state
/// of the user's session.
/// </summary>
public class AuthorizationRequestProcessor(
	IAuthSessionService authSessionService,
	IUserConsentsProvider consentsProvider,
	IRevocationCutoffChecker cutoffChecker,
	ISubjectTypeConverter subjectTypeConverter,
	TimeProvider clock,
	IEnumerable<IAuthorizationResponseBuilder> responseProcessors,
	IConsentConstraintEnforcer consentConstraintEnforcer) : IAuthorizationRequestProcessor
{
	// The ID token hashes the code and access token (OpenID Connect Core 1.0 sections 3.3.2.11 and 3.2.2.10), so
	// it is built last, whatever order the host enabled the flows in.
	private readonly IAuthorizationResponseBuilder[] _responseBuilders =
	[
		..responseProcessors.OrderBy(builder => builder.ResponseType == ResponseTypes.IdToken),
	];

	private readonly AuthSessionSelector _sessionSelector =
		new(authSessionService, cutoffChecker, subjectTypeConverter, clock);

	/// <summary>
	/// Orchestrates the flow for handling a valid authorization request, considering the user's session state,
	/// the need for user consent, and generating appropriate tokens. This method serves as the central logic for
	/// determining how the system should respond based on the client's request and the user's current state.
	/// </summary>
	/// <param name="request">A validated authorization request containing parameters required for processing.</param>
	/// <returns>
	/// An authorization response object, which can either represent a successful authentication, an error,
	/// or a signal that further user interaction is required (e.g., login, consent).
	/// </returns>
	public async Task<AuthorizationResponse> ProcessAsync(ValidAuthorizationRequest request)
	{
		// Ensures the client is permitted to make requests by the current license.
		request.ClientInfo.CheckClientLicense();

		var selected = await _sessionSelector.SelectAsync(request);
		return await selected.MatchAsync(
			authSession => AuthorizeAsync(request, authSession),
			answered => answered);
	}

	/// <summary>
	/// Authorizes the request with the session selected for it: asks for the consent still owed, or issues
	/// what the request asked for.
	/// </summary>
	private async Task<AuthorizationResponse> AuthorizeAsync(ValidAuthorizationRequest request, AuthSession authSession)
	{
		var model = request.Model;

		// Retrieve user consents (i.e., permissions granted for requested scopes/resources/authorization_details).
		// The 'prompt=consent' case is not forgotten but processed inside this call.
		// Cloned BEFORE the consent provider sees the request: it narrows by editing what it was given, and this array
		// is the yardstick a refusal is measured against.
		var requestedDetails = request.AuthorizationDetails is { } asRequested
			? (JsonArray)asRequested.DeepClone()
			: null;

		var userConsents = await consentsProvider.GetUserConsentsAsync(request, authSession);

		// If consent for required scopes, resources, or authorization_details is still pending, handle it.
		if (userConsents.Pending is { Scopes.Length: > 0 }
			or { Resources.Length: > 0 }
			or { AuthorizationDetails.Count: > 0 })
		{
			// If user interaction is disallowed but consent is necessary, return an error.
			if (PromptPages.Asks(model, Prompts.None))
			{
				return new AuthorizationError(
					model,
					ErrorCodes.ConsentRequired,
					"The Authorization Server requires End-User consent.",
					request.ResponseMode,
					model.RedirectUri);
			}

			// A request asking for consent is stamped, so the consent the host records on that page answers it.
			var consentPage = PromptPages.Asks(model, Prompts.Consent)
				? PromptPages.Stamped(model, Prompts.Consent, clock.GetUtcNow())
				: model;
			return new ConsentRequired(consentPage, authSession, userConsents.Pending);
		}

		// A consent the end user gave that grants nothing of what was asked is their refusal, which OpenID Connect
		// Core 1.0, section 3.1.2.6, tells the client with access_denied ("If the End-User denies the request ...")
		if (IsRefusal(request, userConsents, requestedDetails))
		{
			return new AuthorizationError(
				model,
				ErrorCodes.AccessDenied,
				"The end-user refused consent.",
				request.ResponseMode,
				model.RedirectUri);
		}

		// RFC 9396 §7.1: "The authorization details attached to the access token MAY differ from what
		// the client requests", the user authorizing less than was asked being the named case. §7 is what
		// obliges the server to tell the client what it actually got.
		//   Granted.AuthorizationDetails == null    -> legacy provider, no AD opinion; pass through what the
		//                                              validator pipeline produced (backward compat with PR #135).
		//   Granted.AuthorizationDetails is { Count: 0 } AND the request carried AD entries
		//                                           -> user denied every entry; fail with access_denied.
		//   Granted.AuthorizationDetails is non-empty -> explicit consent (possibly narrowed); emit as-is.
		if (userConsents.Granted.AuthorizationDetails is { Count: 0 }
			&& requestedDetails is { Count: > 0 })
		{
			return new AuthorizationError(
				model,
				ErrorCodes.AccessDenied,
				"The end-user denied consent for all requested authorization_details entries.",
				request.ResponseMode,
				model.RedirectUri);
		}

		// Defense-in-depth backstop: the IUserConsentsProvider contract permits a NARROWER grant
		// than the request, never a broader one. Assert that invariant before the granted set
		// reaches the issued token. A violation is a host-side defect (a buggy consent provider, or
		// browser tampering it failed to intersect against the request), so it surfaces as an
		// exception rather than an escalated grant. Symmetric with the strictly narrowing-only
		// TokenAuthorizationContextEvaluator at the token endpoint.
		var enforcedAuthorizationDetails = await consentConstraintEnforcer.EnforceAsync(
			request, userConsents.Granted, CancellationToken.None);

		// C2 (PR #135 review): the JsonArray reference passed to the consent provider and the
		// one placed on AuthorizationContext travel through System.Text.Json on the way to the
		// issued JWT. If a host's IUserConsentsProvider impl parents the borrowed array as a
		// child of its own DTO, the second serialise will throw because the JsonNode is parented
		// twice. DeepClone defensively on the boundary so the two consumers each see independent
		// trees -- matches the DeepClone discipline applied elsewhere (ApplyTo, resolvers).
		var sourceAd = enforcedAuthorizationDetails ?? request.AuthorizationDetails;
		var emittedAuthorizationDetails = sourceAd is { Count: > 0 }
			? (JsonArray?)sourceAd.DeepClone()
			: null;

		var clientId = request.ClientInfo.ClientId;

		// Build an authorization context containing necessary data like client ID, scopes, and claims.
		// The authorization context is used to carry the granted scopes, resources and other key details through
		// the flow.
		var authContext = new AuthorizationContext(
			clientId,
			userConsents.Granted.Scopes,
			userConsents.Granted.Resources,
			model.Claims)
		{
			RedirectUri = model.RedirectUri,
			Nonce = model.Nonce,
			// An empty code_challenge, which a request object carries as written, is no challenge, and the code
			// exchange asks for a verifier unless it is null
			CodeChallenge = model.CodeChallenge.HasValue() ? model.CodeChallenge : null,
			CodeChallengeMethod = model.CodeChallengeMethod,
			ProofKeyThumbprint = model.ProofKeyThumbprint,
			AuthorizationDetails = emittedAuthorizationDetails,
		};

		// Mark the client as affected by this session and update the session's state.
		// Ensures the client is tied to the current session, updating its state to include the session's client ID.
		if (!authSession.AffectedClientIds.Contains(clientId))
		{
			authSession.AffectedClientIds.Add(clientId);
			await authSessionService.SignInAsync(authSession);
		}

		// Initialize a successful authentication result. GrantedScopes carries the consent-narrowed
		// scope set (identical to what the issued token carries) so the response encoder advertises the
		// granted scope on the front-channel scope parameter, not the broader requested set (RFC 6749 §3.3)
		var result = new SuccessfullyAuthenticated(
			model,
			request.ResponseMode,
			authSession.SessionId,
			authSession.AffectedClientIds)
		{
			GrantedScopes = authContext.Scope,
		};

		var authorizedGrant = new AuthorizedGrant(authSession, authContext);

		// Dispatch each requested response-type part to its registered builder. Parts whose builders are not
		// registered (e.g. token / id_token when Implicit Flow is not enabled) cannot reach this point:
		// FlowTypeValidator rejects the request earlier with unsupported_response_type.
		foreach (var builder in _responseBuilders)
		{
			if (!request.Model.ResponseType.HasFlag(builder.ResponseType))
				continue;

			try
			{
				await builder.BuildResponseAsync(request, authorizedGrant, result);
			}
			catch (ClientJwtRefusedException refused)
			{
				// RFC 6749 section 4.1.2.1 knows no invalid_client; an ID token the client cannot be issued is
				// unauthorized_client
				return new AuthorizationError(
					model,
					ErrorCodes.UnauthorizedClient,
					refused.Refusal.ErrorDescription,
					request.ResponseMode,
					model.RedirectUri);
			}
		}

		// Return the final authorization result containing codes and tokens as needed.
		return result;
	}

	/// <summary>
	/// Whether <paramref name="consents"/>, given by the end user, grant nothing of what the request asked for.
	/// </summary>
	/// <remarks>
	/// A request asking for nothing a consent could grant is never refused this way. Authorization details count only
	/// when the request asked for some: then a grant carrying none of them, as no list or as an empty one, grants
	/// nothing of them either. A grant holding a scope or a resource is no refusal, and its missing list passes the
	/// requested details through as the host having no opinion on them.
	/// </remarks>
	private static bool IsRefusal(ValidAuthorizationRequest request, UserConsents consents, JsonArray? requestedDetails)
	{
		var askedForDetails = requestedDetails is { Count: > 0 };
		var askedFor = request.Scope.Length > 0 || request.Resources.Length > 0 || askedForDetails;

		return askedFor &&
		       consents is { GivenAt: not null, Granted: { Scopes.Length: 0, Resources.Length: 0 } } &&
		       (!askedForDetails || consents.Granted.AuthorizationDetails is null or { Count: 0 });
	}
}
