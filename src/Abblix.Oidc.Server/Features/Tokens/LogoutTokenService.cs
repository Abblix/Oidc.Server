// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.SecurityEvents;
using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Implements the <see cref="ILogoutTokenService"/> interface to generate logout tokens.
/// </summary>
/// <param name="logger">Logger for logging operations related to logout token generation.</param>
/// <param name="clock">Clock used for setting token validity timestamps.</param>
/// <param name="subjectTypeConverter">
/// Converter for transforming subject identifiers based on client configurations.</param>
/// <param name="jwtFormatter">Formatter for encoding the generated logout token into a compact serialized format.
/// </param>
/// <param name="tokenIdGenerator">Generator for creating unique JWT identifiers.</param>
public partial class LogoutTokenService(
    ILogger<LogoutTokenService> logger,
    TimeProvider clock,
    ISubjectTypeConverter subjectTypeConverter,
    IClientJwtFormatter jwtFormatter,
    ITokenIdGenerator tokenIdGenerator) : ILogoutTokenService
{
    /// <summary>
    /// Asynchronously creates a logout token based on the provided client information and logout event context.
    /// The token is then encoded to a serialized string format for easy distribution to clients.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="clientInfo">Information about the client that will receive the logout token.</param>
    /// <param name="logoutContext">Contextual information about the logout event, including the user's subject ID
    /// and session ID.</param>
    /// <returns>A task that returns a logout token.
    /// The task result is an <see cref="EncodedJsonWebToken"/>, which includes both the raw token object and its
    /// string representation.</returns>
    public async Task<Result<EncodedJsonWebToken, OidcError>> CreateLogoutTokenAsync(
        TenantDefinition tenant, ClientInfo clientInfo, LogoutContext logoutContext)
    {
        var logoutOptions = clientInfo.BackChannelLogout.NotNull(nameof(clientInfo.BackChannelLogout));
        if (logoutOptions.RequiresSessionId && string.IsNullOrEmpty(logoutContext.SessionId))
        {
            throw new InvalidOperationException($"The client {clientInfo.ClientId} requires session id");
        }

        // Back-Channel Logout 1.0 section 2.4 asks for sub or sid, and sid alone names the session to end. A logout
        // URI outside the sector of a pairwise client is no place for the identifier sealed under that sector.
        var subjectId = PairwiseSectors.AdmitsLogoutSubject(clientInfo)
            ? subjectTypeConverter.Convert(tenant, logoutContext.SubjectId, clientInfo)
            : null;
        if (string.IsNullOrEmpty(subjectId) && string.IsNullOrEmpty(logoutContext.SessionId))
        {
            throw new InvalidOperationException(
                $"Both {nameof(subjectId)} and {nameof(logoutContext.SessionId)} are null or empty, unable to specify the session should be finished");
        }

        var issuedAt = clock.GetUtcNow();

        // The SET builder enforces the required claims. Back-Channel Logout prohibits 'nonce', which the builder does
        // not refuse, so this method must not write it.
        var builder = new SecurityEventTokenBuilder()
            .WithIssuer(logoutContext.Issuer)
            .WithAudience(clientInfo.ClientId)
            .WithJwtId(tokenIdGenerator.GenerateTokenId())
            .WithIssuedAt(issuedAt)
            .WithEvent(LogoutTokenEvents.BackChannelLogout);

        // Either identifier may be absent - the guard above requires one of the two - and an
        // absent one stays off the wire entirely rather than traveling as an empty value.
        if (!string.IsNullOrEmpty(subjectId))
        {
            builder.WithSubject(subjectId);
        }

        if (!string.IsNullOrEmpty(logoutContext.SessionId))
        {
            builder.WithClaim(IanaClaimTypes.Sid, logoutContext.SessionId);
        }

        var logoutToken = builder.Build().Token;

        // Back-Channel Logout 1.0 section 2.4 departs from the SET profile: its own token type and a REQUIRED exp,
        // which bounds how long a lost token still logs somebody out.
        logoutToken.Header.Type = JsonWebTokenTypes.LogoutToken;
        logoutToken.Payload.NotBefore = issuedAt;
        logoutToken.Payload.ExpiresAt = issuedAt + logoutOptions.LogoutTokenExpiresIn;

        // Section 2.4 signs with the ID Token's keys, so the algorithm follows that registration unless overridden per
        // client.
        logoutToken.Header.Algorithm = ResolveSigningAlgorithm(clientInfo);

        LogTokenPrepared(logoutToken.Payload.JwtId, clientInfo.ClientId);

        var jwt = await jwtFormatter.FormatAsync(
            tenant,
            logoutToken,
            clientInfo,
            ClientJwtEncryption.ForIdentityToken(clientInfo));

        return jwt.MapSuccess(encoded => new EncodedJsonWebToken(logoutToken, encoded));
    }

    /// <summary>
    /// Picks the logout token's signature algorithm: the host's explicit per-client override
    /// wins, otherwise the client's registered ID Token algorithm - Back-Channel Logout 1.0
    /// Section 2.4 signs a logout token with the same keys as ID Tokens, so the ID Token
    /// registration is the natural source of the algorithm too.
    /// </summary>
    /// <remarks>
    /// The "none" branch is the one value inheritance must not carry across. A client whose
    /// response types return no ID Token from the authorization endpoint may legally register
    /// <c>id_token_signed_response_alg=none</c> (Dynamic Client Registration 1.0 Section 2) -
    /// there is simply nothing to sign. A logout token has no such escape: it "MUST be signed"
    /// (Back-Channel Logout 1.0 Section 2.4), and validation is told both what to refuse and
    /// what to expect - "an alg with the value none MUST NOT be used for Logout Tokens", while
    /// the value "SHOULD be the default of RS256" (Section 2.6). So an inherited "none" becomes
    /// RS256, the exact value Section 2.6 names, instead of being honored into a logout order
    /// no receiver could verify.
    /// </remarks>
    private static string ResolveSigningAlgorithm(ClientInfo clientInfo)
        => (clientInfo.LogoutTokenSignedResponseAlgorithm ??
            clientInfo.IdentityTokenSignedResponseAlgorithm) switch
        {
            SigningAlgorithms.None => SigningAlgorithms.RS256,
            var algorithm => algorithm,
        };
}
