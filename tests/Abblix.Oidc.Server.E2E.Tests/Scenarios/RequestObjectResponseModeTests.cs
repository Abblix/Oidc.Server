// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A <c>response_mode</c> inside a request object is held to the values the query is held to, a blank one being none.
/// </summary>
public class RequestObjectResponseModeTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    private const string UnsupportedResponseType = "unknown";

    [Theory]
    [InlineData(ResponseTypes.Code, false)]
    [InlineData(ResponseTypes.Code, true)]
    [InlineData(UnsupportedResponseType, false)]
    [InlineData(UnsupportedResponseType, true)]
    public async Task An_unsupported_response_mode_inside_a_request_object_is_refused(string responseType, bool pushed)
    {
        using var response = await SendAsync(responseType, "unknown", pushed);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode == HttpStatusCode.BadRequest,
            $"answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task A_blank_response_mode_inside_a_request_object_is_none(string blank)
    {
        using var accepted = await SendAsync(ResponseTypes.Code, blank, pushed: false);
        AssertInTheQuery(accepted, ResponseParameters.Code);

        using var refused = await SendAsync(UnsupportedResponseType, blank, pushed: false);
        AssertInTheQuery(refused, ResponseParameters.Error);
    }

    /// <summary>
    /// A blank one names none, so the one outside the object holds where outside parameters are merged with it.
    /// </summary>
    [Theory]
    [InlineData("", false)]
    [InlineData(" ", false)]
    [InlineData("", true)]
    public async Task Beside_a_blank_response_mode_the_one_outside_holds_unless_outside_parameters_are_ignored(
        string blank, bool strict)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options => options.IgnoreParametersOutsideRequestObject = strict)));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, new Dictionary<string, string>(CodeRequestParameters())
        {
            [AuthorizationRequest.Parameters.ResponseMode] = blank,
        });

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
                [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.Fragment,
            }),
            TestContext.Current.CancellationToken);

        if (strict)
            AssertInTheQuery(response, ResponseParameters.Code);
        else
            Assert.Contains($"{ResponseParameters.Code}=", response.Headers.Location!.Fragment);
    }

    private static void AssertInTheQuery(HttpResponseMessage response, string parameter)
    {
        var location = response.Headers.Location;
        Assert.True(
            location is not null && location.OriginalString.StartsWith(TestConstants.RedirectUri),
            $"answered {(int)response.StatusCode}, Location {location}");
        Assert.NotNull(System.Web.HttpUtility.ParseQueryString(location.Query)[parameter]);
    }

    private async Task<HttpResponseMessage> SendAsync(string responseType, string responseMode, bool pushed)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, new Dictionary<string, string>(CodeRequestParameters())
        {
            [AuthorizationRequest.Parameters.ResponseType] = responseType,
            [AuthorizationRequest.Parameters.ResponseMode] = responseMode,
        });
        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
        };
        if (!pushed)
        {
            return await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);
        }

        parameters[ClientRequest.Parameters.ClientSecret] = signed.ClientSecret;
        return await FormPostHelpers.PostFormAsync(
            client, discovery.PushedAuthorizationRequestEndpoint!, parameters);
    }
}
