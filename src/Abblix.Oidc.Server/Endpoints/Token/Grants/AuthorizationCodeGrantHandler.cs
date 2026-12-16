// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UriValidation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;


namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// <see cref="IAuthorizationGrantHandler"/> for <c>grant_type=authorization_code</c> (RFC 6749 section 4.1.3).
/// Resolves the code to its stored <see cref="AuthorizedGrant"/>, asserts that the redeeming client is
/// the same one the code was issued to, and, when a <c>code_challenge</c> was bound at the authorization
/// request, runs the RFC 7636 section 4.6 verification by transforming the submitted <c>code_verifier</c> with
/// the recorded <c>plain</c> / <c>S256</c> / <c>S512</c> method.
/// </summary>
/// <param name="authorizationCodeService">Persists, looks up and removes authorization codes.</param>
public class AuthorizationCodeGrantHandler(
    IAuthorizationCodeService authorizationCodeService) : IAuthorizationGrantHandler
{
    /// <summary>
    /// Provides the grant type this handler supports, which is the OAuth 2.0 'authorization_code' grant type.
    /// This information is useful for identifying the handler's capabilities in a broader authorization framework.
    /// </summary>
    public IEnumerable<string> GrantTypesSupported
    {
        get { yield return GrantTypes.AuthorizationCode; }
    }

    /// <summary>
    /// Authorizes a token request asynchronously using the authorization code grant type.
    /// This method validates the authorization code submitted by the client, ensures the client making the request
    /// is the same as the one to whom the code was originally issued, and performs any necessary PKCE checks.
    /// It ensures that all security requirements, including client verification and PKCE validation, are enforced
    /// before tokens are issued.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="request">
    /// The token request containing the authorization code and other necessary parameters.</param>
    /// <param name="clientInfo">
    /// Information about the client, used to verify that the request is valid for this client.</param>
    /// <returns>A task that represents the asynchronous authorization operation.
    /// The result is either an authorized grant or an error indicating why the request failed.</returns>
    /// <param name="clients">The clients of the request being served, where a client a presented token names
    /// is looked up.</param>
    /// <param name="cancellationToken">Abandons the operation when the caller stops waiting.</param>
    public async Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(TenantDefinition tenant, TokenRequest request, ClientInfo clientInfo, IClientInfoProvider clients, CancellationToken cancellationToken)
    {
        // RFC 6749 section 5.2: a missing required parameter is invalid_request, not a server fault.
        if (!request.Code.HasValue())
        {
            return ErrorFactory.MissingParameter(TokenRequest.Parameters.Code);
        }

        var result = await authorizationCodeService.AuthorizeByCodeAsync(tenant, request.Code);
        if (result.TryGetFailure(out var error))
        {
            return error;
        }

        var grant = result.GetSuccess();

        // RFC 6749 section 5.2: a code issued to another client is invalid_grant; unauthorized_client would mean the
        // grant type itself is barred.
        if (grant.Context.ClientId != clientInfo.ClientId)
        {
            return new OidcError(
                ErrorCodes.InvalidGrant,
                "Code was issued for another client");
        }

        if (RedirectUriRefusal(grant.Context, request) is { } redirectUriRefusal)
        {
            return redirectUriRefusal;
        }

        if (PkceRefusal(grant.Context, request) is { } pkceRefusal)
        {
            return pkceRefusal;
        }

        return grant;
    }

    /// <summary>
    /// The refusal the code_verifier of <paramref name="request"/> earns for a code issued under
    /// <paramref name="context"/>, or null where it redeems the code.
    /// </summary>
    private static OidcError? PkceRefusal(AuthorizationContext context, TokenRequest request)
    {
        if (context.CodeChallenge == null && string.IsNullOrEmpty(request.CodeVerifier))
        {
            return null;
        }

        if (context.CodeChallenge == null)
        {
            // draft-ietf-oauth-v2-1-17 sections 4.1.3 and 3.2.4, RFC 9700 section 2.1.1: a code_verifier with no
            // code_challenge is a downgrade or injection attempt, refused as invalid_request.
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "Code verifier was not expected for this authorization code");
        }

        if (string.IsNullOrEmpty(context.CodeChallengeMethod))
        {
            return new OidcError(ErrorCodes.InvalidGrant, "Code challenge method is required");
        }

        // A missing verifier is invalid_grant (RFC 7636 section 4.6), as FAPI 2.0 certification requires, though
        // OAuth 2.1 section 3.2.4 would say invalid_request.
        if (string.IsNullOrEmpty(request.CodeVerifier))
        {
            return new OidcError(ErrorCodes.InvalidGrant, "Code verifier is required");
        }

        // OAuth 2.1 section 4.1.1: "code-verifier = 43*128unreserved". One of another syntax is a request that "is
        // otherwise malformed", which section 3.2.4 names invalid_request, rather than a verifier found not to match
        if (!CodeChallenge.IsWellFormed(request.CodeVerifier))
        {
            return new OidcError(ErrorCodes.InvalidRequest, "Code verifier is malformed");
        }

        // RFC 7636 section 4.6: challenges and the plain verifier are case-sensitive, so the comparison is ordinal.
        if (!string.Equals(
                context.CodeChallenge,
                CodeChallenge.Calculate(context.CodeChallengeMethod, request.CodeVerifier),
                StringComparison.Ordinal))
        {
            return new OidcError(ErrorCodes.InvalidGrant, "Code verifier is not valid");
        }

        return null;
    }

    /// <summary>
    /// The refusal the redirect URI of <paramref name="request"/> earns for a code issued under
    /// <paramref name="context"/>, or null where it redeems the code.
    /// </summary>
    private static OidcError? RedirectUriRefusal(AuthorizationContext context, TokenRequest request)
    {
        // draft-ietf-oauth-v2-1-17 section 10.2, RFC 6749 section 4.1.3: a redirect_uri sent must equal, as written
        // (RFC 9700 section 4.1.3), the one the code was issued at. Other grants ignore it.
        if (request.RedirectUri is not null &&
            !RedirectUriComparison.AreIdentical(context.RedirectUri, request.RedirectUri))
        {
            return new OidcError(
                ErrorCodes.InvalidGrant,
                "The redirect Uri value does not match to the value used before");
        }

        // OAuth 2.1 drops this parameter only because PKCE prevents code injection, so a code without PKCE keeps the
        // RFC 6749 rule: missing where the authorization request had it is invalid_request.
        if (request.RedirectUri is null &&
            context is { CodeChallenge: null, ClientNamedNoRedirectUri: false, RedirectUri: not null })
        {
            return ErrorFactory.MissingParameter(TokenRequest.Parameters.RedirectUri);
        }

        return null;
    }
}
