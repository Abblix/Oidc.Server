// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientInformation;

/// <summary>
/// A client may receive a refresh token when one of its grants redeems it: the refresh token grant, or a token
/// exchange admitting refresh tokens as the subject (RFC 8693 section 3).
/// </summary>
public class RefreshTokenEligibilityTests
{
    private const string AccessToken = "urn:ietf:params:oauth:token-type:access_token";
    private const string RefreshToken = "urn:ietf:params:oauth:token-type:refresh_token";

    [Theory]
    [InlineData(GrantTypes.RefreshToken, null, true)]
    [InlineData(GrantTypes.TokenExchange, null, true)]
    [InlineData(GrantTypes.TokenExchange, RefreshToken, true)]
    [InlineData(GrantTypes.TokenExchange, AccessToken, false)]
    [InlineData(GrantTypes.AuthorizationCode, RefreshToken, false)]
    public void MayReceiveRefreshToken_FollowsTheGrantsThatRedeemOne(
        string grantType, string? exchangedType, bool expected)
    {
        var client = new ClientInfo("client")
        {
            AllowedGrantTypes = [grantType],
            TokenExchangeAllowedSubjectTokenTypes = exchangedType is null ? null : [exchangedType],
        };

        Assert.Equal(expected, client.MayReceiveRefreshToken());
    }
}
