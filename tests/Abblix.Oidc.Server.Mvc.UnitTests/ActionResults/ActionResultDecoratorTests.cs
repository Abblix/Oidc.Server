// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Net.Http.Headers;

namespace Abblix.Oidc.Server.Mvc.UnitTests.ActionResults;

// MVC itself calls ExecuteResultAsync; the synchronous override is a separate implementation a host can hit.
public class ActionResultDecoratorTests
{
    private const string BearerChallenge = $"{TokenTypes.Bearer} realm=\"https://auth.example.com\"";

    [Fact]
    public void The_synchronous_path_applies_the_header_and_executes_the_inner_result()
    {
        var result = new StatusCodeResult(StatusCodes.Status403Forbidden)
            .WithHeader(HeaderNames.WWWAuthenticate, BearerChallenge);

        var response = ActionResultRunner.Run(result);

        Assert.Equal(StatusCodes.Status403Forbidden, response.StatusCode);
        Assert.Equal(BearerChallenge, response.Headers[HeaderNames.WWWAuthenticate].ToString());
    }

    [Fact]
    public void The_synchronous_path_applies_every_layer_of_nested_decorators()
    {
        var result = new StatusCodeResult(StatusCodes.Status200OK).WithAntiFramingHeaders();

        var response = ActionResultRunner.Run(result);

        Assert.Equal(StatusCodes.Status200OK, response.StatusCode);
        Assert.Equal(
            AntiFramingHeaders.ContentSecurityPolicy,
            response.Headers[HeaderNames.ContentSecurityPolicy].ToString());
        Assert.Equal(
            AntiFramingHeaders.XFrameOptions,
            response.Headers[HeaderNames.XFrameOptions].ToString());
    }

    // Dual-scheme challenges (RFC 9449 section 7.1) must append: overwriting would lose a scheme.
    [Fact]
    public void The_synchronous_path_appends_each_challenge_as_its_own_header_line()
    {
        var result = new StatusCodeResult(StatusCodes.Status401Unauthorized)
            .WithAppendHeader(
                HeaderNames.WWWAuthenticate,
                [$"{TokenTypes.DPoP} algs=\"{SigningAlgorithms.RS256}\"", TokenTypes.Bearer]);

        var response = ActionResultRunner.Run(result);

        var challenges = response.Headers[HeaderNames.WWWAuthenticate];

        Assert.Equal(2, challenges.Count);
        Assert.StartsWith(TokenTypes.DPoP, challenges[0]);
        Assert.Equal(TokenTypes.Bearer, challenges[1]);
    }

    // Losing the session-management cookie on this path would silently break session monitoring.
    [Fact]
    public void The_synchronous_path_applies_cookies()
    {
        var result = new StatusCodeResult(StatusCodes.Status200OK).WithAppendCookie(
            AuthorizationResponse.Parameters.SessionState,
            "abc.123",
            new CookieOptions { HttpOnly = false });

        var response = ActionResultRunner.Run(result);

        Assert.Contains(
            $"{AuthorizationResponse.Parameters.SessionState}=abc.123",
            response.Headers[HeaderNames.SetCookie].ToString());
    }
}
