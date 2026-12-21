// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9700 response mode downgrade: a client pinned to form_post must never get its code through a browser URL.
public class ResponseModeRestrictionTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData(ResponseModes.Query)]
    [InlineData(ResponseModes.Fragment)]
    [InlineData(null)]
    public async Task PinnedClient_ExposingOrOmittedMode_IsRejected(string? responseMode)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();

        var queryParams = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ResponseModePinnedClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
        if (responseMode is not null)
            queryParams[AuthorizationRequest.Parameters.ResponseMode] = responseMode;

        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, queryParams);
        var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"/authorize returned {(int)response.StatusCode}, expected an error redirect. Body: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        var location = response.Headers.Location
            ?? throw new InvalidOperationException("/authorize did not set Location header");

        // query and the omitted default deliver the error in the query string; fragment delivers it in
        // the fragment. Read whichever part carries the parameters.
        var carrier = location.Query.Length > 0 ? location.Query : location.Fragment;
        var callback = System.Web.HttpUtility.ParseQueryString(carrier.TrimStart('?', '#'));

        Assert.Equal(ErrorCodes.InvalidRequest, callback[ResponseParameters.Error]);
        Assert.Null(callback[ResponseParameters.Code]);
    }

    [Fact]
    public async Task PinnedClient_FormPost_IsAccepted()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();

        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ResponseModePinnedClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.FormPost,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });
        var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Contains(TestConstants.RedirectUri, body);
        Assert.Contains(ResponseParameters.Code, body);

        // The auto-submit page must never be framed by another origin (clickjacking defense, RFC 9700 section 4.16).
        Assert.True(response.Headers.TryGetValues("Content-Security-Policy", out var csp));
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.True(response.Headers.TryGetValues("X-Frame-Options", out var xFrameOptions));
        Assert.Contains("DENY", xFrameOptions);

        // The page carries the code, so a resource it loads learns nothing of its address (RFC 9700 section 4.2.4)
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
    }
}
