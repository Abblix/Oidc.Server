// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A request object carrying a parameter in a shape it cannot take is an invalid one: RFC 9101 section 7,
/// "invalid_request_object The request parameter contains an invalid Request Object".
/// </summary>
public class RequestObjectMemberShapeTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    [Theory]
    [InlineData("""{ "max_age": "soon" }""", false)]
    [InlineData("""{ "max_age": true }""", false)]
    [InlineData("""{ "max_age": 1.5 }""", false)]
    [InlineData("""{ "max_age": 9223372036854775807 }""", false)]
    [InlineData("""{ "ui_locales": ["!!"] }""", false)]
    [InlineData("""{ "scope": 5 }""", false)]
    [InlineData("""{ "redirect_uri": 5 }""", false)]
    [InlineData("""{ "claims": "acr" }""", false)]
    [InlineData("""{ "authorization_details": {} }""", false)]
    [InlineData("""{ "client_id": 5 }""", false)]
    [InlineData("""{ "max_age": "soon" }""", true)]
    [InlineData("""{ "ui_locales": ["!!"] }""", true)]
    public async Task A_member_of_the_wrong_shape_makes_the_object_invalid(string members, bool pushed)
    {
        using var response = await SendAsync(CodeRequestParameters(), members, pushed);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"answered {(int)response.StatusCode}: {raw}");
        Assert.Equal(
            ErrorCodes.InvalidRequestObject, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    /// <summary>
    /// A null member states no value, so a null scope asks for what a request naming no scope asks for.
    /// </summary>
    [Fact]
    public async Task A_null_scope_is_answered_as_a_request_naming_none()
    {
        using var withNull = await SendAsync(CodeRequestParameters(), """{ "scope": null }""", pushed: false);

        var parameters = CodeRequestParameters();
        parameters.Remove(AuthorizationRequest.Parameters.Scope);
        using var withNone = await SendAsync(parameters, members: null, pushed: false);

        Assert.Equal(AnswerOf(withNone), AnswerOf(withNull));
    }

    private static (HttpStatusCode, string?, bool) AnswerOf(HttpResponseMessage response)
    {
        var answer = System.Web.HttpUtility.ParseQueryString(response.Headers.Location?.Query ?? "");
        return (
            response.StatusCode,
            answer[ResponseParameters.Error],
            answer[ResponseParameters.Code] is not null);
    }

    private async Task<HttpResponseMessage> SendAsync(
        Dictionary<string, string> parameters, string? members, bool pushed)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        parameters[AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId;
        if (members is not null)
        {
            var requestObject = JsonNode.Parse(members)!.AsObject();
            requestObject[JwtClaimTypes.Issuer] = TestConstants.ConfidentialClientId;
            parameters[AuthorizationRequest.Parameters.Request] = UnsignedRequestObject.Of(requestObject);
        }

        if (pushed)
            parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        return pushed
            ? await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters)
            : await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);
    }
}
