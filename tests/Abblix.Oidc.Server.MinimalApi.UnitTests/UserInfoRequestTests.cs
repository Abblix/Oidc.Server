// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.MinimalApi.Model;
using Xunit;
using Core = Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.MinimalApi.UnitTests;

public class UserInfoRequestTests
{
    [Fact]
    public void AccessToken_is_the_token_of_the_form()
    {
#pragma warning disable CS0618
        var request = new UserInfoRequest { AccessToken = "token" };
        Core.UserInfoRequest core = request;

        Assert.Equal("token", request.AccessTokenInForm);
        Assert.Equal("token", request.AccessToken);
        Assert.Equal("token", core.AccessTokenInForm);
        Assert.Equal("token", core.AccessToken);
#pragma warning restore CS0618
    }
}
