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
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A request object is issued by the client the request names. RFC 9101 section 6.3: "The client ID values in the
/// "client_id" request parameter and in the Request Object "client_id" claim MUST be identical".
/// </summary>
public class RequestObjectIssuerTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    /// <summary>How the object is made, and by whom.</summary>
    public enum Object
    {
        UnsignedByAnotherClient,
        SignedByAnotherClient,
        UnsignedNamingItsClientByIssuer,
        UnsignedNamingItsClientByClientId,
    }

    [Theory]
    [InlineData(Object.UnsignedByAnotherClient, true, false)]
    [InlineData(Object.UnsignedByAnotherClient, true, true)]
    [InlineData(Object.UnsignedByAnotherClient, false, false)]
    [InlineData(Object.SignedByAnotherClient, true, false)]
    [InlineData(Object.SignedByAnotherClient, true, true)]
    public async Task An_object_issued_by_another_client_is_refused(Object made, bool signsItsObjects, bool pushed)
    {
        using var response = await SendAsync(made, signsItsObjects, pushed);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode == HttpStatusCode.BadRequest,
            $"answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        Assert.Equal(
            ErrorCodes.InvalidRequestObject, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    [Theory]
    [InlineData(Object.UnsignedNamingItsClientByIssuer, false)]
    [InlineData(Object.UnsignedNamingItsClientByClientId, false)]
    [InlineData(Object.UnsignedNamingItsClientByClientId, true)]
    public async Task An_object_issued_by_the_client_the_request_names_is_accepted(Object made, bool pushed)
    {
        using var response = await SendAsync(made, signsItsObjects: false, pushed);

        if (pushed)
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        else
            Assert.NotNull(
                System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query)[ResponseParameters.Code]);
    }

    /// <summary>
    /// The client store finds a client whichever letter case its id is written in, and the request then names it.
    /// </summary>
    [Theory]
    [InlineData(JwtClaimTypes.Issuer, false)]
    [InlineData(AuthorizationRequest.Parameters.ClientId, true)]
    public async Task An_object_of_the_client_found_by_another_letter_case_is_accepted(string naming, bool sameCase)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var otherCase = TestConstants.ConfidentialClientId.ToUpperInvariant();

        var parameters = CodeRequestParameters();
        parameters[AuthorizationRequest.Parameters.ClientId] = otherCase;
        parameters[AuthorizationRequest.Parameters.Request] = UnsignedRequestObject.Of(new JsonObject
        {
            [naming] = sameCase ? otherCase : TestConstants.ConfidentialClientId,
        });

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        Assert.NotNull(
            System.Web.HttpUtility.ParseQueryString(response.Headers.Location?.Query ?? "")[ResponseParameters.Code]);
    }

    /// <summary>
    /// The client is found before its object is read, so an unknown one is answered about itself.
    /// </summary>
    [Theory]
    [InlineData(false, ErrorCodes.UnauthorizedClient)]
    [InlineData(true, ErrorCodes.InvalidClient)]
    public async Task An_unknown_client_is_refused_before_its_object_is_read(bool pushed, string expectedError)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var parameters = CodeRequestParameters();
        parameters[AuthorizationRequest.Parameters.ClientId] = "unknown-client";
        parameters[AuthorizationRequest.Parameters.Request] = "no object at all";

        using var response = pushed
            ? await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters)
            : await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(expectedError, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    private async Task<HttpResponseMessage> SendAsync(Object made, bool signsItsObjects, bool pushed)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var named = await SignRequestAsync(client, discovery, CodeRequestParameters(), registeredWith: new JsonObject
        {
            [RegistrationMembers.RequireSignedRequestObject] = signsItsObjects,
        });

        var parameters = CodeRequestParameters();
        parameters[AuthorizationRequest.Parameters.ClientId] = named.ClientId;
        parameters[AuthorizationRequest.Parameters.Request] = made switch
        {
            Object.UnsignedByAnotherClient => UnsignedRequestObject.Of(new JsonObject
            {
                [JwtClaimTypes.Issuer] = TestConstants.ConfidentialClientId,
            }),
            Object.SignedByAnotherClient => (await SignRequestAsync(
                client, discovery, new Dictionary<string, string>(), withClientId: false)).RequestObject,
            Object.UnsignedNamingItsClientByIssuer => UnsignedRequestObject.Of(new JsonObject
            {
                [JwtClaimTypes.Issuer] = named.ClientId,
            }),
            Object.UnsignedNamingItsClientByClientId => UnsignedRequestObject.Of(new JsonObject
            {
                [AuthorizationRequest.Parameters.ClientId] = named.ClientId,
            }),
            _ => throw new ArgumentOutOfRangeException(nameof(made), made, null),
        };

        if (!pushed)
        {
            return await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);
        }

        parameters[ClientRequest.Parameters.ClientSecret] = named.ClientSecret;
        return await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters);
    }
}
