// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// FAPI 2.0 Security Profile section 5.3.2.1 has the server "only issue sender-constrained access tokens",
// and a push delivery has no token request to bind them to.
public partial class BackChannelAuthenticationTests
{
    private const string ProfiledClientId = "ciba-profiled";

    private static readonly RsaJsonWebKey ProfiledClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    [Theory]
    [InlineData(ClientSecurityProfile.None, BackchannelTokenDeliveryModes.Push, HttpStatusCode.OK)]
    [InlineData(ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Push, HttpStatusCode.Unauthorized)]
    [InlineData(ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Ping, HttpStatusCode.OK)]
    public async Task A_stored_client_starts_the_flow_in_a_mode_its_profile_admits(
        ClientSecurityProfile profile, string deliveryMode, HttpStatusCode expected)
    {
        await using var host = CreateProfiledHost(profile, new NotificationRecorder());
        var client = CreateClientFor(host);
        await host.Services.GetRequiredService<IClientInfoManager>().AddClientAsync(ProfiledClient(deliveryMode));

        var response = await StartWithAssertionAsync(host, client);

        var body = await ReadJsonAsync(response);
        Assert.True(expected == response.StatusCode, $"{response.StatusCode}: {body}");
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None, true)]
    [InlineData(ClientSecurityProfile.Fapi2, false)]
    public async Task A_push_delivery_is_held_to_the_profile_the_client_has_when_it_completes(
        ClientSecurityProfile profileAtCompletion, bool delivered)
    {
        var deliveries = new NotificationRecorder();
        await using var host = CreateProfiledHost(ClientSecurityProfile.None, deliveries);
        var client = CreateClientFor(host);
        var clients = host.Services.GetRequiredService<IClientInfoManager>();
        var registered = ProfiledClient(BackchannelTokenDeliveryModes.Push);
        await clients.AddClientAsync(registered);

        var started = await ReadJsonAsync(await StartWithAssertionAsync(host, client));
        var authRequestId = started[BackChannelAuthenticationSuccess.Parameters.AuthenticationRequestId]!.GetValue<string>();

        await clients.UpdateClientAsync(registered with { SecurityProfile = profileAtCompletion });
        await CompleteWithSessionAsync(host, authRequestId, ClockOf(host).GetUtcNow());

        var payload = Assert.Single(deliveries.Received).Payload;
        if (delivered)
            Assert.NotNull(payload[ResponseParameters.AccessToken]);
        else
            AssertRefused(payload, authRequestId, ErrorCodes.TransactionFailed);
        await AssertTheRequestIsGoneAsync(host, authRequestId);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None, true)]
    [InlineData(ClientSecurityProfile.Fapi2, false)]
    public async Task A_push_request_stored_earlier_is_held_to_the_profile_the_deployment_has_now(
        ClientSecurityProfile profile, bool delivered)
    {
        var deliveries = new NotificationRecorder();
        await using var host = CreateProfiledHost(profile, deliveries);
        await host.Services.GetRequiredService<IClientInfoManager>()
            .AddClientAsync(ProfiledClient(BackchannelTokenDeliveryModes.Push));

        var now = ClockOf(host).GetUtcNow();
        var lifetime = TimeSpan.FromMinutes(5);
        var pending = new StoredRequest(
            new AuthorizedGrant(
                new AuthSession(LoginHint, Guid.NewGuid().ToString("N"), now, "e2e-test"),
                new AuthorizationContext(ProfiledClientId, [Scopes.OpenId], null)),
            now + lifetime)
        {
            ClientNotificationEndpoint = NotificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };

        string authRequestId;
        using (var scope = host.Services.CreateScope())
        {
            authRequestId = await scope.ServiceProvider
                .GetRequiredService<IBackChannelRequestStorage>()
                .StoreAsync(pending, lifetime);
        }

        await CompleteWithSessionAsync(host, authRequestId, now);

        var payload = Assert.Single(deliveries.Received).Payload;
        if (delivered)
            Assert.NotNull(payload[ResponseParameters.AccessToken]);
        else
            AssertRefused(payload, authRequestId, ErrorCodes.TransactionFailed);
        await AssertTheRequestIsGoneAsync(host, authRequestId);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None, BackchannelTokenDeliveryModes.Push, HttpStatusCode.Created)]
    [InlineData(ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Push, HttpStatusCode.BadRequest)]
    [InlineData(ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Ping, HttpStatusCode.Created)]
    public async Task A_registration_names_a_mode_the_profile_admits(
        ClientSecurityProfile profile, string deliveryMode, HttpStatusCode expected)
    {
        await using var host = CreateProfiledHost(profile, new NotificationRecorder());
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!,
            ProfiledClientMetadata(deliveryMode),
            TestContext.Current.CancellationToken);

        var body = await ReadJsonAsync(response);
        Assert.True(expected == response.StatusCode, $"{response.StatusCode}: {body}");
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ResponseParameters.Error]!.GetValue<string>());
    }

    [Theory]
    [InlineData(null, HttpStatusCode.OK, BackchannelTokenDeliveryModes.Push)]
    [InlineData(ClientSecurityProfile.Fapi2, HttpStatusCode.BadRequest, BackchannelTokenDeliveryModes.Ping)]
    public async Task A_client_stays_held_to_the_profile_its_host_set_through_its_updates(
        ClientSecurityProfile? hostHeldProfile, HttpStatusCode expected, string modeAfterwards)
    {
        await using var host = CreateProfiledHost(ClientSecurityProfile.None, new NotificationRecorder());
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clients = host.Services.GetRequiredService<IClientInfoManager>();
        var provider = host.Services.GetRequiredService<IClientInfoProvider>();

        var registered = await ReadJsonAsync(await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!,
            ProfiledClientMetadata(BackchannelTokenDeliveryModes.Ping),
            TestContext.Current.CancellationToken));
        var clientId = registered[RegistrationResponse.ClientId]!.GetValue<string>();
        await clients.UpdateClientAsync(
            (await provider.TryFindClientAsync(clientId))! with { SecurityProfile = hostHeldProfile });

        var conforming = await UpdateAsync(client, registered, BackchannelTokenDeliveryModes.Ping);
        Assert.Equal(HttpStatusCode.OK, conforming.StatusCode);

        var toPush = await UpdateAsync(client, await ReadJsonAsync(conforming), BackchannelTokenDeliveryModes.Push);
        Assert.Equal(expected, toPush.StatusCode);

        var stored = await provider.TryFindClientAsync(clientId);
        Assert.Equal(hostHeldProfile, stored!.SecurityProfile);
        Assert.Equal(modeAfterwards, stored.BackChannelTokenDeliveryMode);
        Assert.Equal(HttpStatusCode.OK, (await StartWithAssertionAsync(host, client, clientId)).StatusCode);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None, true)]
    [InlineData(ClientSecurityProfile.Fapi2, false)]
    public async Task Discovery_lists_the_push_mode_where_a_client_can_use_it(
        ClientSecurityProfile profile, bool listed)
    {
        await using var host = CreateProfiledHost(profile, new NotificationRecorder());

        var document = JsonNode.Parse(await CreateClientFor(host).GetStringAsync(
            "/.well-known/openid-configuration", TestContext.Current.CancellationToken))!;
        var modes = document[ConfigurationResponse.Parameters.BackchannelTokenDeliveryModesSupported]!.AsArray()
            .Select(mode => mode!.GetValue<string>())
            .ToArray();

        Assert.Contains(BackchannelTokenDeliveryModes.Poll, modes);
        Assert.Contains(BackchannelTokenDeliveryModes.Ping, modes);
        Assert.Equal(listed, modes.Contains(BackchannelTokenDeliveryModes.Push));
    }

    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Push, false)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, true)]
    public async Task A_host_starts_with_a_profiled_client_in_a_mode_its_profile_admits(string deliveryMode, bool starts)
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.PostConfigure<OidcOptions>(options =>
                    options.Clients =
                    [
                        ..options.Clients,
                        ProfiledClient(deliveryMode) with { SecurityProfile = ClientSecurityProfile.Fapi2 },
                    ])));

        if (starts)
        {
            Assert.NotNull(host.Services);
            return;
        }

        var refusal = Assert.ThrowsAny<OptionsValidationException>(() => host.Services);
        Assert.Contains(ProfiledClientId, refusal.Message);
    }

    /// <summary>
    /// A CIBA host whose deployment profile is the given one. The seeded clients authenticate with a shared
    /// secret, which no FAPI deployment starts with, so they are left out.
    /// </summary>
    private WebApplicationFactory<Program> CreateProfiledHost(
        ClientSecurityProfile profile, NotificationRecorder recorder)
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.PostConfigure<OidcOptions>(options =>
                {
                    options.Clients = [];
                    options.DefaultSecurityProfile = profile;
                });

                services.Replace(ServiceDescriptor
                    .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());

                services
                    .AddHttpClient(BackChannelNotificationTransport.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => recorder);
            }));

    private static JsonWebKeySet ProfiledClientJwks()
        => new([ProfiledClientKey.Sanitize(includePrivateKeys: false)]);

    /// <summary>A client every FAPI 2.0 requirement admits, its delivery mode apart.</summary>
    private static ClientInfo ProfiledClient(string deliveryMode) => new(ProfiledClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        Jwks = ProfiledClientJwks(),
        RedirectUris = [new Uri(TestConstants.RedirectUri)],
        AllowedResponseTypes = [[ResponseTypes.Code]],
        AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Ciba],
        BackChannelTokenDeliveryMode = deliveryMode,
        BackChannelClientNotificationEndpoint = NotificationEndpoint,
    };

    /// <summary>The same client as registration metadata.</summary>
    private static JsonObject ProfiledClientMetadata(string deliveryMode) => new()
    {
        [RegistrationMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
        [RegistrationMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.Ciba),
        [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
        [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(ProfiledClientJwks()),
        [RegistrationMembers.BackChannelTokenDeliveryMode] = deliveryMode,
        [RegistrationMembers.BackChannelClientNotificationEndpoint] = NotificationEndpoint.AbsoluteUri,
    };

    /// <summary>An RFC 7592 update by the registration access token the last answer carried.</summary>
    private static async Task<HttpResponseMessage> UpdateAsync(
        HttpClient client, JsonObject lastAnswer, string deliveryMode)
    {
        var metadata = ProfiledClientMetadata(deliveryMode);
        metadata[RegistrationMembers.ClientId] =
            lastAnswer[RegistrationResponse.ClientId]!.GetValue<string>();

        var request = new HttpRequestMessage(
            HttpMethod.Put, lastAnswer[RegistrationResponse.RegistrationClientUri]!.GetValue<string>())
        {
            Content = JsonContent.Create(metadata),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer,
            lastAnswer[RegistrationResponse.RegistrationAccessToken]!.GetValue<string>());

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task<HttpResponseMessage> StartWithAssertionAsync(
        WebApplicationFactory<Program> host, HttpClient client, string clientId = ProfiledClientId)
    {
        var discovery = await FetchDiscoveryAsync(client);
        var now = ClockOf(host).GetUtcNow();
        var assertion = await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = ProfiledClientKey.KeyId },
                Payload =
                {
                    Issuer = clientId,
                    Subject = clientId,
                    Audiences = [discovery.Issuer.OriginalString],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            ProfiledClientKey);

        return await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.ClientNotificationToken] = NotificationToken,
                [ClientRequest.Parameters.ClientId] = clientId,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = assertion,
            });
    }
}
