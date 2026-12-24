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
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// CIBA Core 1.0 section 7.1.1: "The Issuer claim MUST be the client_id of the OAuth Client".
public partial class BackChannelAuthenticationTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_request_object_is_issued_by_the_client_that_authenticated(bool byAnotherClient)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.Request] = UnsignedRequestObject.Of(new JsonObject
                {
                    [JwtClaimTypes.Issuer] = byAnotherClient ? TestConstants.ConfidentialClientId : ciba.ClientId,
                }),
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.True(
            response.StatusCode == (byAnotherClient ? HttpStatusCode.BadRequest : HttpStatusCode.OK),
            $"{(int)response.StatusCode}: {body}");
        if (byAnotherClient)
            Assert.Equal(ErrorCodes.InvalidRequest, body[ResponseParameters.Error]!.GetValue<string>());
    }

    /// <summary>
    /// CIBA Core 1.0 section 7.2 has the client authenticated first, and section 13 has no invalid_request_object.
    /// </summary>
    [Theory]
    [InlineData(true, ErrorCodes.InvalidRequest)]
    [InlineData(false, ErrorCodes.UnauthorizedClient)]
    public async Task An_unreadable_request_object_is_answered_after_the_client_authenticated(
        bool authenticated, string expected)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.Request] = "no object at all",
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = authenticated ? ciba.ClientSecret : "another secret",
            });

        var body = await ReadJsonAsync(response);
        Assert.Equal(expected, body[ResponseParameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_null_scope_in_a_request_object_is_answered_as_a_request_naming_none()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var withNull = await AnswerToAsync(CibaParameters.Request, UnsignedRequestObject.Of(new JsonObject
        {
            [JwtClaimTypes.Issuer] = ciba.ClientId,
            [CibaParameters.Scope] = null,
        }));
        var withNone = await AnswerToAsync(null, null);

        Assert.Equal(withNone, withNull);
        return;

        async Task<(HttpStatusCode, string?)> AnswerToAsync(string? name, string? value)
        {
            var parameters = new Dictionary<string, string>
            {
                [CibaParameters.LoginHint] = LoginHint,
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            };
            if (name is not null)
                parameters[name] = value!;

            using var response = await FormPostHelpers.PostFormAsync(
                client, discovery.BackChannelAuthenticationEndpoint!, parameters);
            var body = await ReadJsonAsync(response);
            return (response.StatusCode, body[ResponseParameters.Error]?.GetValue<string>());
        }
    }
}
