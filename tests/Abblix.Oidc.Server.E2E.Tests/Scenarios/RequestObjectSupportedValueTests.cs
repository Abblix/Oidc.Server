// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Web;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A <c>display</c> and a <c>code_challenge_method</c> inside a request object are held to the values the server
/// supports, and the client is told at its redirect URI.
/// </summary>
public class RequestObjectSupportedValueTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Display, "hologram", ErrorCodes.InvalidRequest)]
    [InlineData(AuthorizationRequest.Parameters.Display, DisplayModes.Popup, null)]
    [InlineData(AuthorizationRequest.Parameters.CodeChallengeMethod, "custom-method", ErrorCodes.InvalidRequest)]
    [InlineData(AuthorizationRequest.Parameters.CodeChallengeMethod, CodeChallengeMethods.S512, null)]
    public async Task A_value_inside_a_request_object_is_one_the_server_supports(
        string parameter, string value, string? error)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, new Dictionary<string, string>(CodeRequestParameters())
        {
            [parameter] = value,
        });

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
            }),
            TestContext.Current.CancellationToken);

        Assert.StartsWith(TestConstants.RedirectUri, response.Headers.Location?.OriginalString);
        var answer = HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal(error, answer[ResponseParameters.Error]);
        Assert.Equal(error is null, answer[ResponseParameters.Code] is not null);
    }

    // OpenID Connect Core 1.0 section 3.1.2.6 and RFC 7636 section 4.4.1: the client is told at its redirect URI.
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Display, "hologram")]
    [InlineData(AuthorizationRequest.Parameters.CodeChallengeMethod, "S384")]
    public async Task A_value_the_server_does_not_support_in_the_query_is_refused_at_the_redirect_uri(
        string parameter, string value)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = new Dictionary<string, string>(CodeRequestParameters())
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [parameter] = value,
        };

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        Assert.StartsWith(TestConstants.RedirectUri, response.Headers.Location?.OriginalString);
        Assert.Equal(
            ErrorCodes.InvalidRequest,
            HttpUtility.ParseQueryString(response.Headers.Location!.Query)[ResponseParameters.Error]);
    }
}
