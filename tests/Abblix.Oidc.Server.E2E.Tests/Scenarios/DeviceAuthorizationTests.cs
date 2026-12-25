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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using DeviceRequest = Abblix.Oidc.Server.Model.DeviceAuthorizationRequest;
using DeviceResponse = Abblix.Oidc.Server.Model.DeviceAuthorizationResponse;
using RegistrationRequest = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 8628 device flow: the device code must stay worthless until a user approves it, and the poll
// redeeming it must be tied to the client that asked for it.
public partial class DeviceAuthorizationTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task The_device_authorization_endpoint_is_published_in_discovery()
    {
        // A constrained device learns the endpoint only from discovery, so an unadvertised one is unreachable.
        var discovery = await FetchDiscoveryAsync(CreateClient());

        Assert.NotNull(discovery.DeviceAuthorizationEndpoint);
        Assert.Contains(GrantTypes.DeviceAuthorization, discovery.GrantTypesSupported!);
    }

    [Fact]
    public async Task A_device_code_is_not_redeemable_before_the_user_approves_it()
    {
        // Tokens from a poll before approval would make approval decorative. The polling delay is zero on
        // this host, so the throttle never answers in the approval gate's place.
        await using var host = CreateHostWithoutPollingDelay();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var device = await RegisterDeviceClientAsync(client, discovery, "pending-poll");

        var authorization = await StartDeviceFlowAsync(client, discovery, device);
        var deviceCode = authorization[DeviceResponse.Parameters.DeviceCode]!.GetValue<string>();

        var response = await PollAsync(client, discovery, device, deviceCode);

        await AssertRefusedAsync(response, ErrorCodes.AuthorizationPending);

        // No token of any kind may ride along with the refusal. An error body that also carried an access
        // token would satisfy an error-code check and still hand over the session.
        var body = await ReadJsonAsync(response);
        Assert.Null(body[TokenResponse.Parameters.AccessToken]);
    }

    [Fact]
    public async Task A_device_code_that_was_never_issued_is_refused()
    {
        // The device code is a bearer credential the client polls with, so guessing one is the direct attack.
        // The server must refuse a code it never minted rather than treating an unknown value as approved.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var device = await RegisterDeviceClientAsync(client, discovery, "unknown-code");

        var response = await PollAsync(client, discovery, device, "a-device-code-this-server-never-issued");

        // invalid_grant, the answer RFC 6749 section 5.2 gives an invalid grant. The answer depends only on
        // the code sent, so the endpoint confirms nothing about which guessed codes once existed.
        await AssertRefusedAsync(response, ErrorCodes.InvalidGrant);
    }

    [Fact]
    public async Task A_device_code_cannot_be_redeemed_by_a_different_client()
    {
        // Without the client binding, a client that saw a code in flight would get tokens for a grant the
        // user approved for another.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var owner = await RegisterDeviceClientAsync(client, discovery, "code-owner");
        var stranger = await RegisterDeviceClientAsync(client, discovery, "code-stranger");

        var authorization = await StartDeviceFlowAsync(client, discovery, owner);
        var deviceCode = authorization[DeviceResponse.Parameters.DeviceCode]!.GetValue<string>();

        var response = await PollAsync(client, discovery, stranger, deviceCode);

        await AssertRefusedAsync(response, ErrorCodes.InvalidGrant);
    }

    [Fact]
    public async Task Starting_a_device_flow_requires_the_client_to_authenticate()
    {
        // Client ids are not secret, so without authentication anyone could mint user codes and phish a user
        // into approving tokens issued under this client.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var device = await RegisterDeviceClientAsync(client, discovery, "wrong-secret");

        var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.DeviceAuthorizationEndpoint!,
            new Dictionary<string, string>
            {
                [DeviceRequest.Parameters.Scope] = Scopes.OpenId,
                [ClientRequest.Parameters.ClientId] = device.ClientId,
                [ClientRequest.Parameters.ClientSecret] = device.ClientSecret + "-tampered",
            });

        // RFC 8628 section 3.2 answers an error the way the token endpoint does: invalid_client, which the token
        // endpoint gives a client authenticating in the body as a 400 without a challenge (OAuth 2.1 section 3.2.4).
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await ReadJsonAsync(response);
        Assert.Equal(ErrorCodes.InvalidClient, body[ErrorResponse.Parameters.Error]!.GetValue<string>());

        // The refusal must also produce no code pair. A rejected request that still minted a user code would
        // leave a code live on the verification page for a user to approve.
        Assert.Null(body[DeviceResponse.Parameters.DeviceCode]);
        Assert.Null(body[DeviceResponse.Parameters.UserCode]);
    }

    [Fact]
    public async Task A_device_request_for_a_scope_the_resource_it_names_declares_is_accepted()
    {
        // A scope declared only by a resource is valid only beside that resource, so the resource has to be
        // read before the scope is judged, as the other endpoints read it.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var device = await RegisterDeviceClientAsync(client, discovery, "device-resource-scope");

        var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.DeviceAuthorizationEndpoint!,
            new Dictionary<string, string>
            {
                [DeviceRequest.Parameters.Scope] = $"{Scopes.OpenId} {TestConstants.ApiScope}",
                [DeviceRequest.Parameters.Resource] = TestConstants.ApiResource,
                [ClientRequest.Parameters.ClientId] = device.ClientId,
                [ClientRequest.Parameters.ClientSecret] = device.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.True(
            response.IsSuccessStatusCode,
            $"device authorization should succeed, got {(int)response.StatusCode}: {body}");
        Assert.NotNull(body[DeviceResponse.Parameters.DeviceCode]);
    }

    [Fact]
    public async Task A_poll_that_arrives_before_the_advertised_interval_is_throttled()
    {
        // Nothing human gates the poll loop, so the server has to enforce the interval it advertises.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var device = await RegisterDeviceClientAsync(client, discovery, "fast-poller");

        var authorization = await StartDeviceFlowAsync(client, discovery, device);
        var deviceCode = authorization[DeviceResponse.Parameters.DeviceCode]!.GetValue<string>();

        Assert.True(authorization[DeviceResponse.Parameters.Interval]!.GetValue<int>() > 0);

        // The first poll is answered on its merits: the interval bounds the gap between polls, and there is
        // no earlier poll yet.
        var first = await PollAsync(client, discovery, device, deviceCode);
        await AssertRefusedAsync(first, ErrorCodes.AuthorizationPending);

        var response = await PollAsync(client, discovery, device, deviceCode);

        await AssertRefusedAsync(response, ErrorCodes.SlowDown);

        // Throttling must not become a way through: the early poll is refused without a token, exactly like
        // a well-timed poll of an unapproved code.
        var body = await ReadJsonAsync(response);
        Assert.Null(body[TokenResponse.Parameters.AccessToken]);
    }

    // A request already stored is judged as it was when it was accepted, so nothing on its way to the token may fail
    [Fact]
    public async Task A_stored_entry_repeating_a_nested_member_is_issued_as_it_is_stored()
    {
        const string repeating =
            """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"},"remittance":{"reference":"A","reference":"B"}}]""";
        const string requested =
            """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";

        await using var host = CreateHostWithoutPollingDelay();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var device = await RegisterDeviceClientAsync(
            client, discovery, "repeated-member", TestConstants.PaymentInitiationType);

        var authorization = await StartDeviceFlowAsync(client, discovery, device, requested);
        await StoreAsRequestedAsync(host, authorization, repeating);
        await ApproveAsync(host, device, authorization, repeating);
        var response = await PollAsync(
            client, discovery, device, authorization[DeviceResponse.Parameters.DeviceCode]!.GetValue<string>());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var accessToken = (await ReadJsonAsync(response))[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        Assert.Equal(
            repeating, DecodeJwtPayload(accessToken)[IanaClaimTypes.AuthorizationDetails]!.ToJsonString());
    }

    private static async Task StoreAsRequestedAsync(
        WebApplicationFactory<Program> host, JsonObject authorization, string details)
    {
        using var tenant = TestTenant.Enter(host.Services);
        var storage = host.Services.GetRequiredService<IDeviceAuthorizationStorage>();

        var stored = await storage.TryGetByUserCodeAsync(
            TestTenant.Of(host.Services), authorization[DeviceResponse.Parameters.UserCode]!.GetValue<string>());
        Assert.NotNull(stored);
        stored.Value.Request.AuthorizationDetails = JsonNode.Parse(details)!.AsArray();

        await storage.UpdateAsync(
            TestTenant.Of(host.Services), stored.Value.Reference, stored.Value.Request, TimeSpan.FromMinutes(5));
    }

    // Approves the user code with the entries given, as a host's verification page does.
    private static async Task ApproveAsync(
        WebApplicationFactory<Program> host, DeviceClient device, JsonObject authorization, string grantedDetails)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var session = new AuthSession(
            "e2e-subject",
            Guid.NewGuid().ToString("N"),
            scope.ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow(),
            "e2e-test");
        var context = new AuthorizationContext(device.ClientId, [Scopes.OpenId], null)
        {
            AuthorizationDetails = JsonNode.Parse(grantedDetails)!.AsArray(),
        };

        Assert.True(await scope.ServiceProvider.GetRequiredService<IUserCodeVerificationService>().ApproveAsync(
            TestTenant.Of(host.Services),
            authorization[DeviceResponse.Parameters.UserCode]!.GetValue<string>(),
            new AuthorizedGrant(session, context)));
    }

    private sealed record DeviceClient(string ClientId, string ClientSecret);

    private WebApplicationFactory<Program> CreateHostWithoutPollingDelay()
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ =>
                    new PostConfigureOptions<OidcOptions>(
                        Options.DefaultName,
                        options => options.DeviceAuthorization!.PollingInterval = TimeSpan.Zero))));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static async Task<DeviceClient> RegisterDeviceClientAsync(
        HttpClient client, DiscoveryDocument discovery, string clientName, params string[] authorizationDetailsTypes)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationRequest.ClientName] = clientName,
            [RegistrationRequest.GrantTypes] = new JsonArray(GrantTypes.DeviceAuthorization),

            // No redirect_uris at all, as none is demanded from a client that can never use one;
            // client_secret_post keeps the credentials in the form body.
            [RegistrationRequest.ResponseTypes] = new JsonArray(),
            [RegistrationRequest.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationRequest.AuthorizationDetailsTypes] =
                new JsonArray([..authorizationDetailsTypes.Select(type => (JsonNode)type)]),
        });

        return new DeviceClient(
            registered[RegistrationResponse.ClientId]!.GetValue<string>(),
            registered[RegistrationResponse.ClientSecret]!.GetValue<string>());
    }

    // Asserts success, so a negative test cannot pass against a flow that never started.
    private static async Task<JsonObject> StartDeviceFlowAsync(
        HttpClient client, DiscoveryDocument discovery, DeviceClient device, string? authorizationDetails = null)
    {
        Assert.NotNull(discovery.DeviceAuthorizationEndpoint);

        var form = new Dictionary<string, string>
        {
            [DeviceRequest.Parameters.Scope] = Scopes.OpenId,
            [ClientRequest.Parameters.ClientId] = device.ClientId,
            [ClientRequest.Parameters.ClientSecret] = device.ClientSecret,
        };
        if (authorizationDetails is not null)
            form[DeviceRequest.Parameters.AuthorizationDetails] = authorizationDetails;

        var response = await FormPostHelpers.PostFormAsync(client, discovery.DeviceAuthorizationEndpoint, form);

        var body = await ReadJsonAsync(response);
        Assert.True(
            response.IsSuccessStatusCode,
            $"device authorization should succeed, got {(int)response.StatusCode}: {body}");

        // Both halves of the pair have to be there: the device polls with one and the user types the other,
        // so a response missing either leaves the flow with no way to finish.
        Assert.NotNull(body[DeviceResponse.Parameters.DeviceCode]);
        Assert.NotNull(body[DeviceResponse.Parameters.UserCode]);

        return body;
    }

    private static async Task<HttpResponseMessage> PollAsync(
        HttpClient client, DiscoveryDocument discovery, DeviceClient device, string deviceCode) =>
        await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.DeviceAuthorization,
            [TokenRequest.Parameters.DeviceCode] = deviceCode,
            [ClientRequest.Parameters.ClientId] = device.ClientId,
            [ClientRequest.Parameters.ClientSecret] = device.ClientSecret,
        });

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static async Task AssertRefusedAsync(HttpResponseMessage response, string expectedError)
    {
        var body = await ReadJsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }
}
