// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class OidcEndpointResolverTests(TestFactory factory) : TestBase(factory), IClassFixture<TestFactory>
{
    private static async Task<string> ResolveAsync(HttpClient client, OidcEndpoints endpoint)
        => await client.GetStringAsync(
            $"{TestConstants.EndpointResolverProbePath}/{endpoint}",
            TestContext.Current.CancellationToken);

    // The whole set catches a mis-keyed entry in the endpoint-to-template table, which would hand out another URL.
    [Theory]
    [InlineData(OidcEndpoints.Authorize, ConfigurationResponse.Parameters.AuthorizationEndpoint)]
    [InlineData(OidcEndpoints.Token, ConfigurationResponse.Parameters.TokenEndpoint)]
    [InlineData(OidcEndpoints.UserInfo, ConfigurationResponse.Parameters.UserInfoEndpoint)]
    [InlineData(OidcEndpoints.EndSession, ConfigurationResponse.Parameters.EndSessionEndpoint)]
    [InlineData(OidcEndpoints.CheckSession, ConfigurationResponse.Parameters.CheckSessionIframe)]
    [InlineData(OidcEndpoints.Keys, ConfigurationResponse.Parameters.JwksUri)]
    [InlineData(OidcEndpoints.Revocation, ConfigurationResponse.Parameters.RevocationEndpoint)]
    [InlineData(OidcEndpoints.Introspection, ConfigurationResponse.Parameters.IntrospectionEndpoint)]
    [InlineData(OidcEndpoints.RegisterClient, ConfigurationResponse.Parameters.RegistrationEndpoint)]
    [InlineData(OidcEndpoints.PushedAuthorizationRequest, ConfigurationResponse.Parameters.PushedAuthorizationRequestEndpoint)]
    [InlineData(OidcEndpoints.BackChannelAuthentication, ConfigurationResponse.Parameters.BackchannelAuthenticationEndpoint)]
    [InlineData(OidcEndpoints.DeviceAuthorization, ConfigurationResponse.Parameters.DeviceAuthorizationEndpoint)]
    public async Task An_endpoint_resolves_to_the_url_discovery_advertises(
        OidcEndpoints endpoint, string discoveryParameter)
    {
        var client = CreateClient();

        var raw = await client.GetStringAsync(
            "/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        var advertised = JsonNode.Parse(raw)!.AsObject()[discoveryParameter]?.GetValue<string>();
        Assert.False(string.IsNullOrEmpty(advertised), $"discovery advertises no {discoveryParameter}");

        Assert.Equal(advertised, await ResolveAsync(client, endpoint));
    }

    // A flag combination names a set, so there is no URL to give: a member of it would be an endpoint never asked for.
    [Theory]
    [InlineData(OidcEndpoints.All)]
    [InlineData(OidcEndpoints.Base)]
    public async Task A_set_of_endpoints_resolves_to_nothing(OidcEndpoints endpoints)
        => Assert.Equal(string.Empty, await ResolveAsync(CreateClient(), endpoints));
}
