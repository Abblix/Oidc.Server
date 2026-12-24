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
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Members of a request object that carry no value: a blank response_mode is one left out (RFC 6749 section 3.1), and a
// null scope is no scope.
public partial class JarRichAuthorizationRequestsTests
{
    [Theory]
    [InlineData("", false)]
    [InlineData(" ", false)]
    [InlineData("", true)]
    public async Task Beside_a_blank_response_mode_the_one_outside_holds_unless_outside_parameters_are_ignored(
        string blank, bool strict)
    {
        await using var host = strict ? CreateStrictHost() : Factory.WithWebHostBuilder(_ => { });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await AuthorizeAsync(
            client,
            discovery,
            AuthorizationRequest.Parameters.ResponseMode,
            blank,
            new() { [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.Fragment });

        var location = response.Headers.Location!;
        Assert.Contains($"{ResponseParameters.Code}=", strict ? location.Query : location.Fragment);
    }

    [Fact]
    public async Task A_null_scope_is_answered_as_a_request_naming_none()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var withNull = await AuthorizeAsync(client, discovery, AuthorizationRequest.Parameters.Scope, null, []);
        using var withNone = await AuthorizeAsync(client, discovery, null, null, []);

        Assert.Equal(AnswerOf(withNone), AnswerOf(withNull));
    }

    private static (HttpStatusCode, string?, bool) AnswerOf(HttpResponseMessage response)
    {
        var answer = System.Web.HttpUtility.ParseQueryString(response.Headers.Location?.Query ?? string.Empty);
        return (
            response.StatusCode,
            answer[ResponseParameters.Error],
            answer[ResponseParameters.Code] is not null);
    }

    // A null name leaves the scope out of the object
    private static async Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string? member,
        string? value,
        Dictionary<string, string> outside)
    {
        var clientId = await RegisterUnsecuredObjectClientAsync(client, discovery, ResponseTypes.Code);
        var claims = UnsecuredObjectClaims(clientId, discovery.Issuer, ResponseTypes.Code, namesIssuer: true);
        claims[AuthorizationRequest.Parameters.ClientId] = clientId;
        if (member is null)
            claims.Remove(AuthorizationRequest.Parameters.Scope);
        else
            claims[member] = value;

        outside[AuthorizationRequest.Parameters.ClientId] = clientId;
        outside[AuthorizationRequest.Parameters.Request] = Unsecured(claims);

        return await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, outside), TestContext.Current.CancellationToken);
    }
}
