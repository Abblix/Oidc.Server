// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using CibaResponse = Abblix.Oidc.Server.Model.BackChannelAuthenticationSuccess.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// CIBA Core 1.0 sections 7.1 and 10.1: the client authenticates at both endpoints of the flow.
public partial class BackChannelAuthenticationTests
{
    private const string PublicClientId = "ciba-public";

    [Fact]
    public async Task A_client_registered_without_authentication_does_not_start_an_authentication()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        await host.Services.GetRequiredService<IClientInfoManager>().AddClientAsync(PublicCibaClient());

        var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [ClientRequest.Parameters.ClientId] = PublicClientId,
            });

        var body = await ReadJsonAsync(response);
        Assert.Null(body[CibaResponse.AuthenticationRequestId]);
        Assert.Equal(ErrorCodes.UnauthorizedClient, body[ResponseParameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_client_registered_without_authentication_does_not_redeem_an_approved_request()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        await host.Services.GetRequiredService<IClientInfoManager>().AddClientAsync(PublicCibaClient());
        var authRequestId = await StoreApprovedRequestAsync(host, PublicClientId);

        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.Ciba,
                [TokenRequest.Parameters.AuthenticationRequestId] = authRequestId,
                [ClientRequest.Parameters.ClientId] = PublicClientId,
            });

        var body = await ReadJsonAsync(response);
        Assert.Null(body[ResponseParameters.AccessToken]);
        Assert.Equal(ErrorCodes.UnauthorizedClient, body[ResponseParameters.Error]!.GetValue<string>());
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.None, BackchannelTokenDeliveryModes.Poll, HttpStatusCode.BadRequest)]
    [InlineData(ClientAuthenticationMethods.None, null, HttpStatusCode.BadRequest)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, BackchannelTokenDeliveryModes.Poll, HttpStatusCode.Created)]
    public async Task A_registration_for_the_flow_names_a_client_authentication_method(
        string method, string? deliveryMode, HttpStatusCode expected)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var registration = new JsonObject
        {
            [RegistrationMembers.ClientName] = $"ciba-{Guid.NewGuid():N}",
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.TokenEndpointAuthMethod] = method,
        };
        if (deliveryMode is not null)
            registration[RegistrationMembers.BackChannelTokenDeliveryMode] = deliveryMode;

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, registration, TestContext.Current.CancellationToken);

        var body = await ReadJsonAsync(response);
        Assert.True(expected == response.StatusCode, $"{response.StatusCode}: {body}");
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ResponseParameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_host_configuring_the_flow_for_a_client_without_authentication_does_not_start()
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.PostConfigure<OidcOptions>(options =>
                    options.Clients = [.. options.Clients, PublicCibaClient()])));

        var refusal = Assert.ThrowsAny<OptionsValidationException>(() => host.Services);
        Assert.Contains(PublicClientId, refusal.Message);
    }

    private static ClientInfo PublicCibaClient() => new(PublicClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        AllowedGrantTypes = [GrantTypes.Ciba],
        AllowedResponseTypes = [],
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
    };

    private static async Task<string> StoreApprovedRequestAsync(
        WebApplicationFactory<Program> host, string clientId)
    {
        var now = ClockOf(host).GetUtcNow();
        var lifetime = TimeSpan.FromMinutes(5);
        var approved = new StoredRequest(
            new AuthorizedGrant(
                new AuthSession(LoginHint, Guid.NewGuid().ToString("N"), now, "e2e-test"),
                new AuthorizationContext(clientId, [Scopes.OpenId], null)),
            now + lifetime)
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };

        using var scope = host.Services.CreateScope();
        return await scope.ServiceProvider
            .GetRequiredService<IBackChannelRequestStorage>()
            .StoreAsync(approved, lifetime);
    }
}
