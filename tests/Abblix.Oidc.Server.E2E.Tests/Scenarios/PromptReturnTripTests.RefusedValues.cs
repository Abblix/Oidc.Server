// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A value a check refuses is stored for the login page as it was sent, so the same check refuses it after the login.
public partial class PromptReturnTripTests
{
    // RFC 8707 section 2: the resource "MUST be an absolute URI", and the refusal is invalid_target.
    private const string RelativeResource = "orders-api";

    private const string SubjectListWithANull = """{"id_token":{"sub":{"values":["subject",null]}}}""";

    public static TheoryData<string, string, string, RequestTransport, bool> RefusedValues() => new()
    {
        { AuthorizationRequest.Parameters.Resource, RelativeResource, ErrorCodes.InvalidTarget, RequestTransport.Query, true },
        { AuthorizationRequest.Parameters.Resource, RelativeResource, ErrorCodes.InvalidTarget, RequestTransport.Query, false },
        { AuthorizationRequest.Parameters.Resource, RelativeResource, ErrorCodes.InvalidTarget, RequestTransport.RequestObject, true },
        { AuthorizationRequest.Parameters.Resource, RelativeResource, ErrorCodes.InvalidTarget, RequestTransport.RequestObject, false },
        { AuthorizationRequest.Parameters.Claims, SubjectListWithANull, ErrorCodes.InvalidRequest, RequestTransport.Query, true },
        { AuthorizationRequest.Parameters.Claims, SubjectListWithANull, ErrorCodes.InvalidRequest, RequestTransport.Query, false },
    };

    [Theory]
    [MemberData(nameof(RefusedValues))]
    public async Task ARefusedValue_IsRefusedAtTheClient_WhetherOrNotALoginComesFirst(
        string name, string value, string error, RequestTransport transport, bool signedIn)
    {
        var (client, endUser, host) = StartErroneous(trustEveryClient: true);
        using var _ = host;
        endUser.HasSession = signedIn;
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = TestConstants.ConfidentialClientId;
        Uri request;
        if (transport == RequestTransport.Query)
        {
            var parameters = AuthorizeParameters(Prompts.Login);
            parameters.Remove(AuthorizationRequest.Parameters.Prompt);
            parameters[name] = value;
            request = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters);
        }
        else
        {
            (clientId, var clientSecret, var requestObject) = await SignedRequestAsync(
                client, discovery, prompt: null, new Dictionary<string, string> { [name] = value });
            request = await FirstLegAsync(client, discovery, clientId, clientSecret, requestObject, pushed: false);
        }

        var location = await RedirectOf(client, request);
        if (!signedIn)
        {
            Assert.Equal(LoginPath, PathOf(location));
            endUser.SignInAgain();
            location = await ReturnFromPage(client, discovery, clientId, location);
        }

        Assert.StartsWith(TestConstants.RedirectUri, location.OriginalString);
        Assert.Equal(error, QueryValue(location, ResponseParameters.Error));
        Assert.Equal(State, QueryValue(location, ResponseParameters.State));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARelativeResource_IsRefusedWhenPushed(bool requestObject)
    {
        var (client, _, host) = Start();
        using var _1 = host;
        var discovery = await FetchDiscoveryAsync(client);
        Dictionary<string, string> form;
        if (requestObject)
        {
            var signed = await SignedRequestAsync(client, discovery, prompt: null, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.Resource] = RelativeResource,
            });
            form = new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                [ClientRequest.Parameters.ClientSecret] = signed.ClientSecret,
                [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
            };
        }
        else
        {
            form = AuthorizeParameters(Prompts.Login);
            form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
            form[AuthorizationRequest.Parameters.Resource] = RelativeResource;
        }

        using var response = await client.PostAsync(
            discovery.PushedAuthorizationRequestEndpoint,
            new FormUrlEncodedContent(form),
            TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.InvalidTarget, JsonNode.Parse(body)![ErrorResponse.Parameters.Error]!.GetValue<string>());
    }
}
