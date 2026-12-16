// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class RarMetadataTests(TestFactory factory) : RarTestBase(factory)
{
    [Fact]
    public async Task Discovery_exposes_token_exchange_grant_type()
    {
        // Advertised because the host opts in with AddTokenExchangeGrant().
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        Assert.NotNull(discovery.GrantTypesSupported);
        Assert.Contains(GrantTypes.TokenExchange, discovery.GrantTypesSupported);
    }

    [Fact]
    public async Task Discovery_exposes_authorization_details_types_supported()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        Assert.NotNull(discovery.AuthorizationDetailsTypesSupported);
        Assert.Contains(TestConstants.PaymentInitiationType, discovery.AuthorizationDetailsTypesSupported);
    }

    [Fact]
    public async Task Dynamic_client_registration_round_trips_authorization_details_types_metadata()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var requested = new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
            [RegistrationMembers.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.AuthorizationDetailsTypes] = new JsonArray { TestConstants.PaymentInitiationType },
        };
        var registered = await RegisterClientAsync(client, discovery, requested);

        var echoed = registered[ClientRegistrationResponse.Parameters.AuthorizationDetailsTypes] as JsonArray;
        Assert.NotNull(echoed);
        Assert.Single(echoed);
        Assert.Equal(TestConstants.PaymentInitiationType, echoed[0]!.GetValue<string>());
    }

    [Fact]
    public async Task Embedded_test_license_rejects_an_issuer_it_does_not_name()
    {
        // The embedded test license names only TestConstants.Issuer and its http form, so it cannot be lifted into
        // another host. Fetching discovery first boots the host, which is what loads the license.
        var client = CreateClient();
        _ = await FetchDiscoveryAsync(client);
        using var tenant = TestTenant.Enter(Factory.Services);
        var served = Factory.Services.GetRequiredService<ITenantAccessor>().CurrentTenant();
        var catalog = Factory.Services.GetRequiredService<ITenantCatalog>();

        Assert.Equal(TestConstants.Issuer, LicenseChecker.CheckIssuer(TestConstants.Issuer, served, catalog));

        var ex = Assert.ThrowsAny<InvalidOperationException>(
            () => LicenseChecker.CheckIssuer("https://attacker.example.com", served, catalog));
        Assert.Contains("license", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 9396 section 9.2
    [Fact]
    public async Task Introspection_response_echoes_authorization_details_from_access_token()
    {
        var tokenResponse = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson);
        var accessToken = tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.IntrospectionEndpoint);

        using var introspectRequest = new HttpRequestMessage(HttpMethod.Post, discovery.IntrospectionEndpoint);
        introspectRequest.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [IntrospectionRequest.Parameters.Token] = accessToken,
            [IntrospectionRequest.Parameters.TokenTypeHint] = UserInfoRequest.Parameters.AccessToken,
        });
        var response = await client.SendAsync(introspectRequest, TestContext.Current.CancellationToken);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"introspect failed: {(int)response.StatusCode} {raw}");

        var body = JsonNode.Parse(raw)?.AsObject();
        Assert.NotNull(body);
        Assert.True(body[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());

        var echoed = body[IanaClaimTypes.AuthorizationDetails] as JsonArray;
        Assert.NotNull(echoed);
        Assert.Equal(PaymentInitiationWireJson, echoed.ToJsonString());
    }
}
