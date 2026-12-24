// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Exceptions;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Handles authorization requests by fetching, validating, processing and encoding the response.
/// </summary>
/// <param name="fetcher">Resolves the effective authorization request, including dereferencing pushed
/// (RFC 9126) or request-object (OIDC Core §6) variants.</param>
/// <param name="validator">Performs protocol-level validation of the resolved request prior to processing.</param>
/// <param name="processor">Produces the validated authorization result projected onto the wire.</param>
/// <param name="responseEncoder">Applies iss/scope gating and, for a JARM request, packs the response
/// parameters into the response JWT, at the single convergence point for success and every error variant.</param>
/// <param name="authSessionService">The host's sessions, which tell whether the end user is authenticated before an
/// error is redirected. Without them an error is redirected at once.</param>
/// <param name="cutoffChecker">The revocation cutoffs, so a session the server no longer honors counts as nobody
/// signed in.</param>
/// <param name="clientInfoProvider">Finds the client whose redirect URIs are judged.</param>
/// <param name="redirectUriTrust">Decides whether an authorization error may be redirected to the client. Without it,
/// or without <paramref name="clientInfoProvider"/>, every error is.</param>
public class AuthorizationHandler(
    IAuthorizationRequestFetcher fetcher,
    IAuthorizationRequestValidator validator,
    IAuthorizationRequestProcessor processor,
    IAuthorizationResponseEncoder responseEncoder,
    IAuthSessionService? authSessionService = null,
    IRevocationCutoffChecker? cutoffChecker = null,
    IClientInfoProvider? clientInfoProvider = null,
    IRedirectUriTrustPolicy? redirectUriTrust = null)
    : IAuthorizationHandler
{
    /// <summary>
    /// Asynchronously handles an authorization request by first fetching the request if necessary,
    /// validating the request and then processing it to generate an authorization response.
    /// </summary>
    /// <param name="request">The authorization request to be handled. This can be a direct request or a reference
    /// to an external request that needs to be fetched.</param>
    /// <returns>A task that returns an <see cref="AuthorizationResponse"/>.
    /// This response can be either an authorization success response or an error response based on the fetching,
    /// validation and processing outcomes.</returns>
    /// <exception cref="UnexpectedTypeException">Thrown if the validation result is of an unexpected type.</exception>
    /// <remarks>
    /// The handling process involves three main steps:
    /// 1. Fetching of the authorization request if specified by a request or request_uri parameter.
    /// 2. Validation of the authorization request against predefined criteria to ensure its legitimacy and completeness.
    /// 3. Processing of the validated request to generate an authorization response, which could involve user
    ///    authentication, consent handling, and token issuance.
    ///
    /// This method ensures that only requests meeting the necessary validation criteria are processed,
    /// maintaining the integrity and security of the authorization flow.
    /// </remarks>
    public async Task<AuthorizationResponse> HandleAsync(Model.AuthorizationRequest request)
    {
        // Produce the response through the full processing chain (including the session-management
        // decorator that sets session_state), then let the encoder apply iss/scope gating and - for a
        // JARM request - pack the parameters into the response JWT. Encoding happens here, at the single
        // convergence point for success and every error variant, after session_state is finalised.
        var response = await ProduceResponseAsync(request);
        Task<bool>? verdict = null;
        Task<bool> Redirected(AuthorizationError error) => verdict ??= IsRedirectedAsync(error);
        if (await AuthenticationOwedAsync(response, Redirected) is { } login)
            return login;

        var encoded = await EncodeAsync(response);
        return await KeptAtTheServerUnlessTrustedAsync(encoded, Redirected);
    }

    /// <summary>
    /// Encodes the response in place, or answers with the error of a client no JWT can be issued to.
    /// </summary>
    private async Task<AuthorizationResponse> EncodeAsync(AuthorizationResponse response)
    {
        try
        {
            await responseEncoder.EncodeAsync(response);
            return response;
        }
        catch (ClientJwtRefusedException refused) when (response is SuccessfullyAuthenticated success)
        {
            // The error response of RFC 6749 section 4.1.2.1, in the plain mode the JARM mode delivers through
            return new AuthorizationError(
                success.Model,
                ErrorCodes.UnauthorizedClient,
                refused.Refusal.ErrorDescription,
                success.ResponseMode,
                success.Model.RedirectUri) { Issuer = success.Issuer };
        }
    }

    /// <summary>
    /// The login an authorization error owes before it is redirected, when nobody is signed in. RFC 9700 section
    /// 4.11.2: "The authorization server MUST always authenticate the user first and, with the exception of the silent
    /// authentication use case, prompt the user for credentials when needed, before redirecting the user."
    /// </summary>
    /// <remarks>
    /// The login page sends the request back by its request_uri as it does a valid one, the same check fails again,
    /// and the error is redirected. Only an error that is going to be redirected owes the login, so one without a
    /// redirect URI, or for a client whose redirect URIs are not trusted, is answered by the server at once.
    /// </remarks>
    private async Task<LoginRequired?> AuthenticationOwedAsync(
        AuthorizationResponse response,
        Func<AuthorizationError, Task<bool>> redirected)
    {
        if (response is not AuthorizationError { RedirectUri: not null, Model: var model } error ||
            model.Prompt == Prompts.None ||
            authSessionService is null ||
            !await redirected(error) ||
            await AnyoneSignedInAsync(authSessionService))
        {
            return null;
        }

        return new LoginRequired(model);
    }

    /// <summary>
    /// An authorization error for a client whose redirect URIs are not trusted, answered by the server rather than at
    /// the client's redirect URI. RFC 9700 section 4.11.2 has the server "only automatically redirect the user agent if
    /// it trusts the redirection URI", while every error reaches the user agent without the end user choosing that
    /// client: a refused request, a declined consent, a silent request. Decided after encoding, so a packed error is
    /// answered without its JWT.
    /// </summary>
    private static async Task<AuthorizationResponse> KeptAtTheServerUnlessTrustedAsync(
        AuthorizationResponse response,
        Func<AuthorizationError, Task<bool>> redirected)
    {
        if (response is not AuthorizationError { RedirectUri: not null } error ||
            await redirected(error))
        {
            return response;
        }

        return error with { RedirectUri = null, ResponseJwt = null };
    }

    /// <summary>
    /// Whether <paramref name="error"/> may be redirected to its client. <see cref="HandleAsync"/> asks it once per
    /// request and hands the verdict to the login owed before an error and to the error kept at the server, so a policy
    /// answering differently the second time cannot let an error skip the login and still be redirected. An error naming
    /// no client has no client to trust, so it stays at the server like an untrusted one.
    /// </summary>
    private async Task<bool> IsRedirectedAsync(AuthorizationError error)
    {
        if (clientInfoProvider is null || redirectUriTrust is null)
            return true;

        return error.Model.ClientId is { } clientId &&
               await clientInfoProvider.TryFindClientAsync(clientId) is { } client &&
               await redirectUriTrust.IsTrustedAsync(client);
    }

    private async Task<bool> AnyoneSignedInAsync(IAuthSessionService sessions)
    {
        await foreach (var session in sessions.GetAvailableAuthSessions())
        {
            if (cutoffChecker is null || !await cutoffChecker.IsSessionRefusedAsync(session))
                return true;
        }

        return false;
    }

    private async Task<AuthorizationResponse> ProduceResponseAsync(Model.AuthorizationRequest request)
    {
        var fetchResult = await fetcher.FetchAsync(request);

        if (fetchResult.TryGetFailure(out var fetchError))
            return new AuthorizationError(request, fetchError);

        request = fetchResult.GetSuccess();

        var validationResult = await validator.ValidateAsync(request);

        return await validationResult.MatchAsync(
            onSuccess: processor.ProcessAsync,
            onFailure: error => Task.FromResult<AuthorizationResponse>(new AuthorizationError(request, error)));
    }
}
