// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Endpoints.Token;

/// <summary>
/// Refuses a second redemption of an authorization code, and revokes the tokens the first one issued, in
/// compliance with OAuth 2.0 security best practices. Two defences, split by WHEN the repeat arrives
/// rather than by where: the claim refuses one arriving beside the first, and the issued tokens written
/// back at the key catch one arriving after it. Both hold across processes.
/// </summary>
/// <remarks>
/// Neither is complete on its own terms. The claim reads the value under the same hold of the gate that
/// removes it, so on ONE node two callers cannot be handed the same grant; across processes the gate
/// holds nothing and both can be, which is issue 435. And the write-back is what the second defence
/// rests on, so a first redemption that ends without issuing tokens leaves nothing for it to catch. The
/// refusal this class returns is the same string either way.
/// <para>
/// This class decorates the standard token request processing flow with additional security measures
/// to ensure the integrity of the authorization process. It detects when an authorization code,
/// which should only be used once, is attempted to be used multiple times. In such cases, it revokes any
/// tokens previously issued with that code and denies the request, effectively mitigating potential
/// security risks associated with code reuse.
/// </para>
/// </remarks>
/// <param name="processor">The underlying token request processor to be enhanced.</param>
/// <param name="tokenRegistry">The registry used for managing token states and revocation.</param>
/// <param name="authorizationCodeService">
/// The service responsible for managing the lifecycle of authorization codes.</param>
/// <param name="grantRevocation">Revokes the refresh token family the first redemption founded.</param>
/// <param name="clock">The moment a reuse is caught, no earlier than the family's founding.</param>
[method: ActivatorUtilitiesConstructor]
public class AuthorizationCodeReusePreventingDecorator(
    ITokenRequestProcessor processor,
    ITokenRegistry tokenRegistry,
    IAuthorizationCodeService authorizationCodeService,
    GrantRevocation grantRevocation,
    TimeProvider clock): ITokenRequestProcessor
{
    /// <summary>
    /// Creates a decorator that reads the system clock.
    /// </summary>
    /// <param name="processor">The underlying token request processor to be enhanced.</param>
    /// <param name="tokenRegistry">The registry used for managing token states and revocation.</param>
    /// <param name="authorizationCodeService">
    /// The service responsible for managing the lifecycle of authorization codes.</param>
    public AuthorizationCodeReusePreventingDecorator(
        ITokenRequestProcessor processor,
        ITokenRegistry tokenRegistry,
        IAuthorizationCodeService authorizationCodeService)
        : this(
            processor,
            tokenRegistry,
            authorizationCodeService,
            new GrantRevocation(tokenRegistry),
            TimeProvider.System)
    {
    }

    /// <summary>
    /// Processes a valid token request, including revoking existing tokens if necessary and registering new tokens.
    /// </summary>
    /// <param name="request">The valid token request to process.</param>
    /// <returns>
    /// A task that returns a <see cref="TokenIssued"/> on success or an <see cref="OidcError"/> on failure.
    /// </returns>
    public async Task<Result<TokenIssued, OidcError>> ProcessAsync(ValidTokenRequest request)
    {
        if (request is not { Model: { GrantType: GrantTypes.AuthorizationCode, Code: {} code } })
        {
            return await processor.ProcessAsync(request);
        }

        // A code a redemption already issued tokens for is reused, whatever else the request would be answered with,
        // so it is refused and what was issued is revoked before anything else is decided
        if (request.AuthorizedGrant is { IssuedTokens: { Length: > 0 } redeemedTokens, GrantId: var grantId })
        {
            // Revoked while the code still names it, so the next reuse completes a revocation the store failed
            await RevokeAsync(redeemedTokens, grantId, request.ClientInfo);
            await authorizationCodeService.RemoveAuthorizationCodeAsync(code);
            return AlreadyUsed();
        }

        // Claim the code by removing it. Not atomically, whatever the store's method names suggest: the
        // extension assembles the protocol from separate Get, Set and Remove calls, and says so. This
        // happens AFTER the grant
        // validators have already checked client binding and PKCE, so a failed validation never
        // reaches here and never burns the code - but two concurrent redemptions of a valid code
        // now contend for a single claim instead of both passing a stale "not yet used" check.
        var claim = await authorizationCodeService.RemoveAuthorizationCodeAsync(code);

        // The code did not come back. The claim answers with the grant only when this caller ran the
        // protocol to the end with its own claim still in the store, so everything short of that arrives
        // here as one outcome - and there is no listing the ways, which is what the sibling comments this
        // branch rewrote were each short of. It reaches a single caller with no competitor as readily as
        // a contended one: a first request refused for scope or resource never writes the grant back, so
        // the client's next attempt with that code finds nothing.
        //
        // The refusal below is the right answer for whatever arrived, and a diagnosis for none of it.
        // Whichever of them it was, this redemption loses - reject without issuing a second set.
        if (!claim.TryGetSuccess(out var claimedGrant))
            return AlreadyUsed();

        // The claimed grant carries tokens from a redemption that ended after this request read the code.
        // Revoke those tokens (OAuth 2.0 Security BCP section 4.13) and reject.
        if (claimedGrant.IssuedTokens is { Length: > 0 } issuedTokens)
        {
            await RevokeAsync(issuedTokens, claimedGrant.GrantId, request.ClientInfo);
            return AlreadyUsed();
        }

        // We won the claim - proceed with processing the request using the decorated processor.
        var result = await processor.ProcessAsync(request);

        // Register issued tokens as part of the authorization code grant
        if (result.TryGetSuccess(out var tokenResponse))
        {
            var issuedTokensList = new List<TokenInfo>();

            void TryRegisterToken(JsonWebToken? token)
            {
                if (token is { Payload: { JwtId: { } jwtId, ExpiresAt: { } expiresAt }})
                {
                    issuedTokensList.Add(new TokenInfo(jwtId, expiresAt));
                }
            }

            TryRegisterToken(tokenResponse.AccessToken.Token);
            TryRegisterToken(tokenResponse.RefreshToken?.Token);

            if (issuedTokensList.Count > 0)
            {
                // The family the refresh token founded is written back too, for a reuse to revoke it
                await authorizationCodeService.UpdateAuthorizationGrantAsync(
                    code,
                    request.AuthorizedGrant with
                    {
                        IssuedTokens = issuedTokensList.ToArray(),
                        GrantId = tokenResponse.RefreshToken?.Token.Payload.GrantId,
                    },
                    request.ClientInfo.AuthorizationCodeExpiresIn);
            }
        }

        return result;
    }

    /// <summary>
    /// Revokes what the first redemption of a reused code issued.
    /// </summary>
    /// <remarks>
    /// RFC 6749 section 4.1.2: the server "SHOULD revoke (when possible) all tokens previously issued based on that
    /// authorization code", which RFC 9700 section 4.2.4 repeats. Those include what the first redemption's refresh
    /// token was rotated into since, and the access tokens minted from it, so the family it founded is revoked with
    /// the tokens it issued. A grant that records no family has its own tokens revoked.
    /// </remarks>
    private async Task RevokeAsync(TokenInfo[] issuedTokens, string? grantId, ClientInfo client)
    {
        var now = clock.GetUtcNow();

        // A mark ends at its token's expiry: an expired token needs none, and a store may refuse one
        foreach (var (jwtId, expiresAt) in issuedTokens.Where(token => now < token.ExpiresAt))
        {
            await tokenRegistry.SetStatusAsync(jwtId, JsonWebTokenStatus.Revoked, expiresAt);
        }

        // The family was founded at the first redemption, which is no later than now
        if (grantId is { Length: > 0 })
        {
            await grantRevocation.RevokeAsync(grantId, client, now, issuedTokens.Max(token => token.ExpiresAt));
        }
    }

    private static OidcError AlreadyUsed()
        => new(ErrorCodes.InvalidGrant, "The authorization code was already used");
}
