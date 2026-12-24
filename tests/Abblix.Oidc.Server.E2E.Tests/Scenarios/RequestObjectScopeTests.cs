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
/// Where the parameters outside a request object are ignored (RFC 9101 section 6.3), the object is the whole request
/// and names its scope.
/// </summary>
public class RequestObjectScopeTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    [Theory]
    [InlineData(true, false, Scopes.OpenId, true)]
    [InlineData(true, false, null, false)]
    [InlineData(true, false, "", false)]
    [InlineData(true, false, "   ", false)]
    [InlineData(true, true, Scopes.OpenId, true)]
    [InlineData(true, true, null, false)]
    [InlineData(false, false, null, true)]
    [InlineData(false, true, null, true)]
    public async Task A_request_object_that_is_the_whole_request_names_its_scope(
        bool strict, bool pushed, string? scope, bool accepted)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options => options.IgnoreParametersOutsideRequestObject = strict)));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var claims = new JsonObject
        {
            [JwtClaimTypes.Issuer] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
        };
        foreach (var (name, value) in CodeRequestParameters())
            claims[name] = value;
        claims.Remove(AuthorizationRequest.Parameters.Scope);
        if (scope is not null)
            claims[AuthorizationRequest.Parameters.Scope] = scope;

        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.Request] = UnsignedRequestObject.Of(claims),
        };
        if (pushed)
            parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        using var response = pushed
            ? await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters)
            : await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var success = pushed ? HttpStatusCode.Created : HttpStatusCode.SeeOther;
        Assert.True(
            response.StatusCode == (accepted ? success : HttpStatusCode.BadRequest),
            $"answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        if (!accepted)
        {
            Assert.Equal(
                ErrorCodes.InvalidRequestObject, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
        }
    }
}
