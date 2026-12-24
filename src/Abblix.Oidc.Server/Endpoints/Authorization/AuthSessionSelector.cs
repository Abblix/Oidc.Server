// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using AuthorizationResponse = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Decides which signed-in session answers an authorization request, or which interaction or error has to
/// answer it first: the end user logging in, creating an account or choosing among several sessions.
/// </summary>
internal sealed class AuthSessionSelector(
	IAuthSessionService authSessionService,
	IRevocationCutoffChecker cutoffChecker,
	ISubjectTypeConverter subjectTypeConverter,
	TimeProvider clock)
{
	private readonly UnrevokedSessions _unrevoked = new(cutoffChecker);

	/// <summary>
	/// The values of <c>prompt</c> that ask which session goes on, in the order their pages come: account selection,
	/// then authentication. Account creation comes before them, and consent is asked after a session is chosen.
	/// </summary>
	private static readonly string[] SessionPrompts = [Prompts.SelectAccount, Prompts.Login];

	/// <summary>
	/// Goes on with the session the request proceeds with, or answers the request where none is chosen yet.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="request">The validated authorization request.</param>
	/// <param name="goOn">Answers the request with the session chosen, given the request to go on with.</param>
	public async Task<AuthorizationResponse> GoOnWithSessionAsync(
		TenantDefinition tenant, ValidAuthorizationRequest request,
		Func<ValidAuthorizationRequest, AuthSession, Task<AuthorizationResponse>> goOn)
	{
		var selected = await SelectAsync(tenant, request);
		return await selected.MatchAsync(
			chosen => goOn(chosen.Request, chosen.Session),
			answered => answered);
	}

	/// <summary>
	/// Selects the session the request proceeds with.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="request">The validated authorization request.</param>
	/// <returns>The single session to authorize with and the request to go on with, or the response that answers the
	/// request instead.</returns>
	public async Task<Result<(ValidAuthorizationRequest Request, AuthSession Session), AuthorizationResponse>> SelectAsync(
		TenantDefinition tenant, ValidAuthorizationRequest request)
	{
		var (authSessions, authenticationLevelUnmet, heldByHost) = await GetAvailableAuthSessionsAsync(tenant, request);

		var model = request.Model;
		if (CreationToAnswer(model))
		{
			if (!heldByHost.Exists(session => Answers(model, Prompts.Create, session)))
				return new RegistrationRequired(await SentToAsync(model, heldByHost, Prompts.Create));

			// Only what that page gave goes on now: a session held before it waits for a page of its own
			authSessions = authSessions.FindAll(session => Answers(model, Prompts.Create, session));
			request = request with { Model = PromptPages.CreationAnswered(model, authSessions.Count > 0) };
		}

		var (prompt, sessionsAnswering) = PromptStillAsked(request.Model, authSessions);
		var chosen = await ChooseAsync(request, sessionsAnswering, prompt, authenticationLevelUnmet, heldByHost);
		return chosen.MapSuccess(session => (request, session));
	}

	/// <summary>
	/// Answers the request by the number of sessions left to it and the prompt it still asks for.
	/// </summary>
	private async Task<Result<AuthSession, AuthorizationResponse>> ChooseAsync(
		ValidAuthorizationRequest request,
		List<AuthSession> authSessions,
		string? prompt,
		bool authenticationLevelUnmet,
		List<AuthSession> heldByHost)
	{
		var model = request.Model;
		switch (authSessions.Count, prompt)
		{
			// An unmet essential acr (OpenID Connect Core 1.0 section 5.5.1.1) with interaction forbidden gets the code of
			// the OpenID unmet_authentication_requirements spec: login_required would send the client to retry in vain.
			case (0, Prompts.None) when authenticationLevelUnmet:
				return new AuthorizationError(
					model,
					ErrorCodes.UnmetAuthenticationRequirements,
					"The authentication the request requires could not be performed.",
					request.ResponseMode,
					model.RedirectUri);

			case (0, Prompts.None):
				return new AuthorizationError(
					model,
					ErrorCodes.LoginRequired,
					"The Authorization Server requires End-User authentication.",
					request.ResponseMode,
					model.RedirectUri);

			case (> 1, Prompts.None):
				return new AuthorizationError(
					model,
					ErrorCodes.AccountSelectionRequired,
					"The End-User is to select a session at the Authorization Server.",
					request.ResponseMode,
					model.RedirectUri);

			// With no session at all, the selection page is where the end user reaches another account; one the request's
			// filters left out goes to login, since picking it again could not pass them.
			case (> 0, Prompts.SelectAccount):
			case (0, Prompts.SelectAccount) when heldByHost.Count == 0:
				return await SendToAccountSelectionAsync(model, authSessions, heldByHost);

			case (0, _) or (_, Prompts.Login):
				return await SendToLoginAsync(model, heldByHost);

			// If multiple sessions exist, prompt the user to select an account. Sessions that all answered an earlier
			// selection page are asked again under a new stamp, so the next pick narrows them.
			case (> 1, _):
				return PromptPages.Asks(model, Prompts.SelectAccount) || PromptPages.Asks(model, Prompts.Create)
					? await SendToAccountSelectionAsync(model, authSessions, heldByHost)
					: new AccountSelectionRequired(model, authSessions.ToArray());

			case (1, _):
				return authSessions.Single();

			default:
				throw new InvalidOperationException(
					$"Unexpected number of auth sessions: {authSessions.Count} or prompt: {prompt}");
		}
	}

	/// <summary>
	/// Sends the end user to choose an account, stamping the request with the moment, so the request coming back with
	/// a session signed in since is not sent there again.
	/// </summary>
	private async Task<AccountSelectionRequired> SendToAccountSelectionAsync(
		Model.AuthorizationRequest model,
		List<AuthSession> authSessions,
		List<AuthSession> heldByHost)
	{
		// Authenticating on the selection page also answers a requested login and its max_age; picking an older
		// session still leaves the login page to come.
		string[] prompts = model.Prompted?.ContainsKey(Prompts.Login) is true
			? [Prompts.SelectAccount]
			: [Prompts.SelectAccount, Prompts.Login];

		return new AccountSelectionRequired(await SentToAsync(model, heldByHost, prompts), authSessions.ToArray());
	}

	/// <summary>
	/// Sends the end user to log in, stamping the request with the moment, so the request coming back with a session
	/// authenticated since is not sent there again: neither for the login it asks nor by its max_age.
	/// </summary>
	/// <remarks>
	/// The stamp is set whether or not the request asks for login, since a request sent here by its max_age or for
	/// want of a session is answered by the authentication alike. An account selection the request also asks for is
	/// not stamped here: a login page may sign the end user in without asking anything, as a request not asking for
	/// login lets it, and the account it signs in to is not one the end user chose. The selection page follows.
	/// </remarks>
	private async Task<LoginRequired> SendToLoginAsync(Model.AuthorizationRequest model, List<AuthSession> heldByHost)
		=> new(await SentToAsync(model, heldByHost, Prompts.Login));

	/// <summary>
	/// The request sent to the page of <paramref name="prompts"/>, which no session the host already holds answers.
	/// </summary>
	private Task<Model.AuthorizationRequest> SentToAsync(
		Model.AuthorizationRequest model,
		List<AuthSession> heldByHost,
		params string[] prompts)
		=> PromptPages.SentToAsync(
			model,
			clock,
			(sent, prompt) => heldByHost.Exists(session => Answers(sent, prompt, session)),
			prompts);

	/// <summary>
	/// The prompt the request still asks this selection for, and the sessions that may answer the request.
	/// </summary>
	/// <remarks>
	/// The request comes back from each page still carrying its prompt, and asking again would send the end user round
	/// in a loop. The pages come in the server's order whatever order the client wrote: account selection, then
	/// authentication; consent is asked after a session is chosen. Each is answered by a session the host wrote since
	/// the server sent the end user there, and the request proceeds with those sessions alone.
	/// </remarks>
	private static (string? Prompt, List<AuthSession> Sessions) PromptStillAsked(
		Model.AuthorizationRequest model,
		List<AuthSession> authSessions)
	{
		if (PromptPages.Asks(model, Prompts.None))
			return (Prompts.None, authSessions);

		foreach (var prompt in SessionPrompts)
		{
			// The sessions signed in since the registration page were chosen there; one held before is for the end user to
			// pick, whether or not the request asks for a selection
			var chosenByCreation = prompt == Prompts.SelectAccount && PromptPages.Asks(model, Prompts.Create);
			if (!PromptPages.Asks(model, prompt) && !(chosenByCreation && authSessions.Count > 0))
				continue;

			var answering = authSessions.FindAll(session => Answers(model, prompt, session));
			if (answering.Count == 0)
				return (prompt, authSessions);

			authSessions = answering;
		}

		return (null, authSessions);
	}

	/// <summary>
	/// Whether the request asks for account creation and no session has answered it yet.
	/// </summary>
	/// <remarks>
	/// Initiating User Registration 1.0 section 4.1 has the value ask for "the account creation experience rather than
	/// the login experience", so any session signed in since the registration page was shown answers it, one the
	/// request's criteria leave out included: showing the page again does not raise a level or bring another end user.
	/// </remarks>
	private static bool CreationToAnswer(Model.AuthorizationRequest model)
		=> PromptPages.Asks(model, Prompts.Create) &&
		   !PromptPages.Asks(model, Prompts.None) &&
		   !PromptPages.IsCreationAnswered(model);

	/// <summary>
	/// Whether <paramref name="session"/> answers the page of <paramref name="prompt"/> the server sent the end user to.
	/// </summary>
	/// <remarks>
	/// Beside account creation, a session authenticated since is signed in since, at a host recording no sign-in too.
	/// </remarks>
	private static bool Answers(Model.AuthorizationRequest model, string prompt, AuthSession session)
		=> PromptPages.AnsweredBy(model, prompt, AnswerOf(prompt, session)) ||
		   (PromptPages.Asks(model, Prompts.Create) &&
		    PromptPages.AnsweredBy(model, prompt, session.AuthenticationTime));

	/// <summary>
	/// The moment <paramref name="session"/> was written in a way that answers the page of <paramref name="prompt"/>:
	/// authenticated for a login, signed in for an account created or chosen.
	/// </summary>
	private static DateTimeOffset? AnswerOf(string prompt, AuthSession session) => prompt switch
	{
		Prompts.Login => session.AuthenticationTime,
		Prompts.Create or Prompts.SelectAccount => session.SignedInAt,
		_ => throw new ArgumentOutOfRangeException(nameof(prompt), prompt, "No session answers this prompt"),
	};

	/// <summary>
	/// The sessions that satisfy <paramref name="maxAge"/>, the request's max_age or the client's default_max_age.
	/// </summary>
	/// <remarks>
	/// OpenID Connect Core 1.0 section 3.1.2.1: "If the elapsed time is greater than this value, the OP MUST attempt
	/// to actively re-authenticate the End-User." A session authenticated after the server sent the end user to
	/// authenticate for this request is that re-authentication, so it satisfies the request however long the end user
	/// took; measured against the clock alone, a max_age shorter than the login would send them round the login page
	/// for good.
	/// </remarks>
	private IEnumerable<AuthSession> WithinMaxAge(
		Model.AuthorizationRequest model,
		TimeSpan maxAge,
		IEnumerable<AuthSession> authSessions)
	{
		// The elapsed time is compared, since a max_age may reach further back than the calendar does
		var now = clock.GetUtcNow();
		return authSessions.Where(
			session => now - session.AuthenticationTime < maxAge || AuthenticatedForThisRequest(model, session));
	}

	/// <summary>
	/// Whether <paramref name="session"/> was authenticated after the server sent the end user to authenticate for
	/// this request: to log in, or to create an account.
	/// </summary>
	private static bool AuthenticatedForThisRequest(Model.AuthorizationRequest model, AuthSession session)
		=> PromptPages.AnsweredBy(model, Prompts.Login, session.AuthenticationTime) ||
		   PromptPages.AnsweredBy(model, Prompts.Create, session.AuthenticationTime);

	/// <summary>
	/// The authentication levels of the request's acr_values, or else of the client's default_acr_values.
	/// </summary>
	/// <remarks>
	/// An essential acr naming levels overrides the default as acr_values do (OpenID Connect Dynamic Client
	/// Registration 1.0 section 2). A voluntary one leaves it in force.
	/// </remarks>
	private static string[]? AcceptedLevels(ValidAuthorizationRequest request) => request switch
	{
		{ Model.AcrValues: { Length: > 0 } requested } => requested,
		{ RequiredAuthContextClassRefs: { Length: > 0 } } => null,
		_ => request.ClientInfo.DefaultAcrValues,
	};

	/// <summary>
	/// Retrieves the available authentication sessions based on the request's constraints (e.g., max age, ACR values).
	/// This function ensures that only sessions meeting the request's criteria (e.g., recency, security level)
	/// are used.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="request">The validated request: its model supplies max age and ACR values, its client
	/// the default_max_age and default_acr_values fallbacks, and it carries the end user an
	/// <c>id_token_hint</c> named.</param>
	/// <returns>The sessions matching the request's criteria; whether an authentication level the request required is
	/// what left none of them, which is a different answer to the client than having nobody signed in; and every session
	/// the host held before the filters, which tells a session the filters left out from none at all.</returns>
	private async ValueTask<(List<AuthSession> Sessions, bool AuthenticationLevelUnmet, List<AuthSession> HeldByHost)>
		GetAvailableAuthSessionsAsync(TenantDefinition tenant, ValidAuthorizationRequest request)
	{
		var model = request.Model;
		var clientInfo = request.ClientInfo;

		// Read once, so the sessions the host held before the filters below are known without asking it again
		var heldByHost = new List<AuthSession>();
		await foreach (var session in authSessionService.GetAvailableAuthSessions())
			heldByHost.Add(session);

		IEnumerable<AuthSession> authSessions = heldByHost;

		// Without max_age, the client's default_max_age applies (OpenID Connect Dynamic Client Registration 1.0
		// section 2: "The max_age request parameter overrides this default value").
		if ((model.MaxAge ?? clientInfo.DefaultMaxAge) is { } maxAge)
			authSessions = WithinMaxAge(model, maxAge, authSessions);

		if (AcceptedLevels(request) is { Length: > 0 } acrValues)
		{
			authSessions = authSessions.Where(
				session => AuthenticationLevels.Accept(acrValues, session.AuthContextClassRef));
		}

		// OpenID Connect Core 1.0 section 3.1.2.2: only the named end user may succeed; id_token_hint and claims each
		// bind. A login page returning the same session without prompting loops back here.
		if (request.IdTokenHintSubject is { } hinted)
			authSessions = authSessions.Where(
				session => subjectTypeConverter.Names(tenant, session, [hinted], clientInfo));

		if (request.RequestedSubjects is { } requested)
			authSessions = authSessions.Where(
				session => subjectTypeConverter.Names(tenant, session, requested, clientInfo));

		// Revocation reaches sessions too: what follows mints with a fresh iat no token-side cutoff catches. Read after
		// the cheap filters, so a ruled-out session costs no store lookup.
		var candidates = await _unrevoked.KeepAsync(tenant, authSessions);

		// An essential acr filters (OpenID Connect Core 1.0 section 5.5.1.1), letting the end user step up; last and
		// over the materialised list, so the endpoint can tell what THIS requirement removed.
		if (request.RequiredAuthContextClassRefs is not { Length: > 0 } requiredAcrValues)
			return (candidates, false, heldByHost);

		var atRequiredLevel = candidates.FindAll(
			session => AuthenticationLevels.Accept(requiredAcrValues, session.AuthContextClassRef));

		return (atRequiredLevel, candidates.Count > 0 && atRequiredLevel.Count == 0, heldByHost);
	}
}
