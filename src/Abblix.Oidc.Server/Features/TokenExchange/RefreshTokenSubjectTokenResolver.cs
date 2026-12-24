// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.TokenExchange;

/// <summary>
/// <see cref="ISubjectTokenResolver"/> for the <c>urn:ietf:params:oauth:token-type:refresh_token</c>
/// subject type. Refresh tokens issued by this AS are JWT-formatted with <c>typ=rt+jwt</c>; the
/// resolver validates the JWT, enforces the typ header, and recovers the original
/// <see cref="Endpoints.Token.Interfaces.AuthorizedGrant"/> via
/// <see cref="IRefreshTokenService.AuthorizeByRefreshTokenAsync"/>. The grant's subject, scope,
/// and <c>authorization_details</c> become the exchanged token's starting point.
/// </summary>
/// <remarks>
/// The grant is rebuilt from the token's own claims. A token already spent or revoked is refused here exactly as in
/// the refresh_token grant.
/// </remarks>
/// <param name="jwtValidator">Reads the refresh token: first that it is authentic, then, once the requesting client
/// is found entitled to present it, what is recorded about it.</param>
/// <param name="refreshTokenService">Resolves the JWT to the original authorised grant.</param>
/// <param name="clientInfoProvider">Resolves the client the refresh token was issued to, whose sector opens a
/// pairwise subject back to the real subject.</param>
public sealed class RefreshTokenSubjectTokenResolver(
    IAuthServiceJwtValidator jwtValidator,
    IRefreshTokenService refreshTokenService,
    IClientInfoProvider clientInfoProvider) : ISubjectTokenResolver
{
    private readonly IAuthServiceJwtReader _jwtReader = WholeTokenReader.Of(jwtValidator);

    /// <inheritdoc/>
    public Task<Result<SubjectTokenContext, OidcError>> ResolveAsync(
        string subjectToken,
        CancellationToken cancellationToken)
        => ResolveAsync(subjectToken, presenter: null, cancellationToken);

    /// <summary>
    /// Resolves a refresh token <paramref name="presenter"/> presents, refusing one it may not exchange.
    /// </summary>
    /// <param name="subjectToken">The raw refresh token as it arrived on the wire.</param>
    /// <param name="presenter">The client asking for the exchange, or null when the caller did not say.</param>
    /// <param name="cancellationToken">A token to cancel the asynchronous operation.</param>
    internal async Task<Result<SubjectTokenContext, OidcError>> ResolveAsync(
        string subjectToken,
        ClientInfo? presenter,
        CancellationToken cancellationToken)
    {
        var validation = await ReadAsync(subjectToken, presenter);
        if (!validation.TryGetSuccess(out var jwt))
            return validation.GetFailure();

        // The refresh token was issued to its original client (not necessarily the requesting one); the real
        // subject is opened against that client's sector.
        var originalClientId = jwt.Payload.ClientId;
        var originalClient = originalClientId is null
            ? null
            : await clientInfoProvider.TryFindClientAsync(originalClientId);
        if (originalClient is null)
        {
            return new OidcError(ErrorCodes.InvalidRequest, "The subject_token's client is not known.");
        }

        // A refresh token exists only for offline access, so withdrawing the permission of its client ends it here too.
        if (originalClient.OfflineAccessAllowed != true)
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "The subject_token's client is not allowed offline access.");
        }

        // RFC 9700 section 2.2.2: a token that must rotate cannot be exchanged, as no refresh token is issued; RFC
        // 8693 section 2.2.2 answers a token unacceptable by policy with invalid_request.
        if (RefreshTokenRotationPolicy.MustRotate(originalClient, jwt.Payload))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "The subject_token is a public client's refresh token bound to no DPoP key, which is not exchanged.");
        }

        var grantLookup = await refreshTokenService.AuthorizeByRefreshTokenAsync(jwt, originalClient);
        if (!grantLookup.TryGetSuccess(out var grant))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "The subject_token does not refer to a known grant.");
        }

        // DeepClone detaches AuthorizationDetails / Actor from the recovered grant's storage
        // instance so mutations downstream do not leak back into stored state.
        var authorizationDetails = (JsonArray?)grant.Context.AuthorizationDetails?.DeepClone();
        var act = (JsonObject?)grant.Context.Actor?.DeepClone();

        return new SubjectTokenContext(
            Subject: grant.AuthSession.Subject,
            Issuer: grant.AuthSession.IdentityProvider,
            Scope: grant.Context.Scope,
            AuthorizationDetails: authorizationDetails)
        {
            Act = act,
            IdentityProvider = grant.AuthSession.IdentityProvider,

            // Origin tracking from the recovered grant -- the refresh_token names the client it was
            // issued to. Mismatch with the requesting client triggers the handler's cross-client guard.
            OriginalClientId = grant.Context.ClientId,
            ProofKeyThumbprint = grant.Context.ProofKeyThumbprint,
            CertificateSha256Thumbprint = grant.Context.CertificateSha256Thumbprint,

            // Refresh tokens always have typ=rt+jwt (enforced above). Recording it here makes
            // the typ-confusion check at the handler uniform across resolvers.
            JwtTokenType = jwt.Header.Type,
        };
    }

    /// <summary>
    /// <paramref name="subjectToken"/> as a refresh token this server issued and still honors, which
    /// <paramref name="presenter"/> may present.
    /// </summary>
    private async Task<Result<JsonWebToken, OidcError>> ReadAsync(string subjectToken, ClientInfo? presenter)
    {
        // The audience holds the resources of the grant the token continues, so it need not name this server
        var authentic = await _jwtReader.ReadAuthenticAsync(
            subjectToken, TokenTypePolicy.Exactly(JwtTypes.RefreshToken), ServiceTokenValidation.AnyAudience);
        if (!authentic.TryGetSuccess(out var token))
            return InvalidToken;

        // The cross-client guard runs before the records are read, or reading would let another client revoke the grant
        // of a superseded token.
        if (presenter is { AllowCrossClientSubjectTokenExchange: false } && !token.BelongsTo(presenter.ClientId))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "subject_token was issued to a different client than the one presenting it.");
        }

        var recorded = await _jwtReader.ReadRecordsAsync(token, ServiceTokenValidation.AnyAudience);
        return recorded.TryGetSuccess(out var valid) ? valid : InvalidToken;
    }

    /// <summary>
    /// The answer to a token that is not a refresh token this server issued and still honors.
    /// </summary>
    private static OidcError InvalidToken
        => new(ErrorCodes.InvalidRequest, "The subject_token is invalid or has expired.");
}
