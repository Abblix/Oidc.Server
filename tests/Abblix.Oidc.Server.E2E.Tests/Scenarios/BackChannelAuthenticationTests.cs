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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using CibaResponse = Abblix.Oidc.Server.Model.BackChannelAuthenticationSuccess.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// The default host registers only a throwing IUserDeviceAuthenticationHandler, so tests needing an
// auth_req_id build an isolated host with a handler that accepts the user.
public partial class BackChannelAuthenticationTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task An_auth_req_id_is_not_redeemable_before_the_user_authenticates()
    {
        // Issuing an auth_req_id is not consent: tokens for a pending request would let any client that
        // knows a phone number or an email address get a token for that person.
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var authRequestId = await InitiateAsync(client, discovery, ciba);

        var response = await RedeemAsync(client, discovery, ciba, authRequestId);
        var body = await ReadJsonAsync(response);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.AuthorizationPending, body[ErrorResponse.Parameters.Error]!.GetValue<string>());

        // The half that matters: an error code alongside a usable token would be the breach this test exists
        // to catch.
        Assert.Null(body[TokenResponse.Parameters.AccessToken]);
    }

    [Fact]
    public async Task An_auth_req_id_cannot_be_redeemed_by_a_different_client()
    {
        // The auth_req_id is the only handle a poll carries, so without an ownership check
        // any registered client holding one could collect tokens approved for another.
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var initiator = await RegisterCibaClientAsync(client, discovery);
        var bystander = await RegisterCibaClientAsync(client, discovery);

        var authRequestId = await InitiateAsync(client, discovery, initiator);

        var response = await RedeemAsync(client, discovery, bystander, authRequestId);
        var body = await ReadJsonAsync(response);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
        Assert.Null(body[TokenResponse.Parameters.AccessToken]);
    }

    [Fact]
    public async Task A_request_without_a_user_hint_is_rejected()
    {
        // The hint alone names the person to contact, so a server guessing for a hintless request
        // would authenticate a user nobody asked for.
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.False(response.IsSuccessStatusCode, $"a hintless request must not be accepted: {body}");
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
        Assert.Null(body[CibaResponse.AuthenticationRequestId]);
    }

    [Fact]
    public async Task An_unauthenticated_request_does_not_start_an_authentication()
    {
        // This endpoint makes a user's device ring: left open, it spams or phishes anyone
        // whose identifier is known and reveals which identifiers exist.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
            });

        var body = await ReadJsonAsync(response);
        Assert.False(response.IsSuccessStatusCode, $"an unauthenticated request must not be accepted: {body}");

        // CIBA Core 1.0 section 13 lists invalid_client, "Client authentication failed", under HTTP 401.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClient, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
        Assert.Null(body[CibaResponse.AuthenticationRequestId]);
    }

    [Fact]
    public async Task An_auth_req_id_that_was_never_issued_is_refused()
    {
        // A client polls this grant repeatedly, so it is a guessing oracle: a never-issued value buys nothing.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.Ciba,
                [TokenRequest.Parameters.AuthenticationRequestId] = "an-auth-req-id-this-server-never-issued",
                [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.False(response.IsSuccessStatusCode, $"an unknown auth_req_id must not be accepted: {body}");
        Assert.Null(body[TokenResponse.Parameters.AccessToken]);
    }

    [Fact]
    public async Task The_backchannel_authentication_endpoint_is_published_in_discovery()
    {
        // A CIBA client has no other way to find this endpoint - there is no browser to redirect and no
        // well-known path to fall back on. An endpoint that is enabled but unadvertised is unreachable.
        var discovery = await FetchDiscoveryAsync(CreateClient());

        Assert.NotNull(discovery.BackChannelAuthenticationEndpoint);
    }

    [Fact]
    public async Task A_push_client_is_delivered_its_tokens_at_the_notification_endpoint()
    {
        // Push mints tokens at completion and posts them to the client, so a token never delivered, sent to
        // the wrong place or without the notification token looks the same as success.
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);

        var authRequestId = await InitiateAsync(client, discovery, ciba, RequestedDetails, NotificationToken);
        await CompleteAsync(host, authRequestId, RequestedDetails);

        var delivery = Assert.Single(deliveries.Received);
        Assert.Equal(NotificationEndpoint, delivery.Endpoint);

        // Without the notification token the POST is unsolicited. CIBA Core 1.0 section 10.3.1 names
        // Bearer, and a client's middleware would reject the token under another scheme.
        Assert.Equal("Bearer", delivery.AuthorizationScheme);
        Assert.Equal(NotificationToken, delivery.BearerToken);

        // Every member the client is issued, not just the one that proves something arrived. Each of these
        // can be dropped from the payload on its own, and an assertion only on access_token sees none of it.
        var payload = delivery.Payload;
        Assert.Equal(authRequestId, payload["auth_req_id"]!.GetValue<string>());
        Assert.False(string.IsNullOrEmpty(payload["access_token"]?.GetValue<string>()));
        Assert.False(string.IsNullOrEmpty(payload["id_token"]?.GetValue<string>()));
        Assert.Equal(TokenTypes.Bearer, payload["token_type"]!.GetValue<string>());
        Assert.True(payload["expires_in"]!.GetValue<int>() > 0);

        // CIBA Core 1.0 section 10.3.1: in push mode the ID token carries the auth_req_id, which the
        // client MUST check, so without the claim it cannot accept the notification.
        var idToken = DecodeJwtPayload(payload[BackChannelPushNotificationRequest.Parameters.IdToken]!.GetValue<string>());

        // Read from the delivered ID token, not storage, and by the literal claim name a client reads,
        // so a renamed constant does not pass.
        Assert.Equal(
            authRequestId,
            idToken["urn:openid:params:jwt:claim:auth_req_id"]!.GetValue<string>());

        // Removing the request is this library's choice, not CIBA Core 1.0 section 10.3.1: a push client
        // never comes to the token endpoint, so a kept record would be an orphan.
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();
        Assert.Null(await storage.TryGetAsync(TestTenant.Of(host.Services), authRequestId));
    }

    [Fact]
    public async Task The_narrowing_a_host_performs_at_completion_reaches_the_pushed_token()
    {
        // A push client never redeems, so a narrowed approval counts only if it reaches the bytes on the wire;
        // asserting it in storage would prove only that the host wrote it down.
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);

        var authRequestId = await InitiateAsync(client, discovery, ciba, BothDetails, NotificationToken);
        await CompleteAsync(host, authRequestId, ApprovedDetail);

        var delivered = Assert.Single(deliveries.Received);
        var granted = ReadAuthorizationDetails(delivered.Payload[BackChannelPushNotificationRequest.Parameters.AccessToken]!.GetValue<string>());

        var entry = Assert.Single(granted);
        Assert.Equal(TestConstants.PaymentInitiationType, entry!["type"]!.GetValue<string>());

        // The action is what separates the two entries, so it is what proves the refused one was dropped
        // rather than that the array merely came out the right length.
        Assert.Equal("status", entry["actions"]![0]!.GetValue<string>());
    }

    [Fact]
    public async Task A_push_grant_the_per_type_validator_refuses_delivers_an_error_and_no_tokens()
    {
        // A push client is never judged at the token endpoint, so the per-type gate runs here. The grant keeps
        // the requested type and raises the amount, which only the per-type validator can see.
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);

        var authRequestId = await InitiateAsync(client, discovery, ciba, RequestedDetails, NotificationToken);

        // With nothing requested, the type comparison one step earlier refuses first and the client
        // sees the same error without the per-type validator being asked.
        await AssertTheRequestCarriesWhatWasAskedFor(host, authRequestId);

        await CompleteAsync(host, authRequestId, DetailWithAHigherAmount);

        var delivered = Assert.Single(deliveries.Received);
        Assert.Equal(ErrorCodes.AccessDenied, delivered.Payload[BackChannelPushErrorNotificationRequest.Parameters.Error]!.GetValue<string>());
        Assert.Equal(authRequestId, delivered.Payload[BackChannelPushErrorNotificationRequest.Parameters.AuthReqId]!.GetValue<string>());
        Assert.False(delivered.Payload.ContainsKey(BackChannelPushNotificationRequest.Parameters.AccessToken));

        // And the request does not sit there afterwards. A push client never polls, so a refused request
        // left in storage is an orphan nobody reads until it expires.
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();
        Assert.Null(await storage.TryGetAsync(TestTenant.Of(host.Services), authRequestId));
    }

    [Fact]
    public async Task A_push_grant_no_end_user_could_produce_tells_the_client_the_transaction_failed()
    {
        // An entry without its amount is a fault in the host's code, which the validator throws. The request
        // is already taken, so the client is told the transaction failed and the host gets the exception.
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);

        var authRequestId = await InitiateAsync(client, discovery, ciba, RequestedDetails, NotificationToken);
        await AssertTheRequestCarriesWhatWasAskedFor(host, authRequestId);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CompleteAsync(host, authRequestId, DetailWithoutAmount));

        var delivered = Assert.Single(deliveries.Received);
        Assert.Equal(ErrorCodes.TransactionFailed, delivered.Payload[BackChannelPushErrorNotificationRequest.Parameters.Error]!.GetValue<string>());
        Assert.False(delivered.Payload.ContainsKey(BackChannelPushNotificationRequest.Parameters.AccessToken));
    }

    // A request already stored is judged as it was when it was accepted, so nothing on its way to the token may fail
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    [InlineData(BackchannelTokenDeliveryModes.Push)]
    public async Task A_stored_entry_repeating_a_nested_member_is_issued_as_it_is_stored(string deliveryMode)
    {
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientWithDetailsAsync(client, discovery, deliveryMode);

        var authRequestId = await InitiateAsync(
            client,
            discovery,
            ciba,
            RequestedDetails,
            deliveryMode == BackchannelTokenDeliveryModes.Poll ? null : NotificationToken);
        await StoreAsRequestedAsync(host, authRequestId, DetailRepeatingANestedMember);
        await CompleteAsync(host, authRequestId, DetailRepeatingANestedMember);

        var issued = deliveryMode == BackchannelTokenDeliveryModes.Push
            ? Assert.Single(deliveries.Received).Payload
            : await ReadJsonAsync(await RedeemAsync(client, discovery, ciba, authRequestId));

        Assert.Null(issued[ErrorResponse.Parameters.Error]);
        Assert.Equal(
            DetailRepeatingANestedMember,
            ReadAuthorizationDetails(issued[TokenResponse.Parameters.AccessToken]!.GetValue<string>()).ToJsonString());
    }

    private const string LoginHint = ReachableUserDeviceHandler.Subject;

    // Absolute https because dynamic registration requires it; the recorder stands in, so it never resolves.
    private static readonly Uri NotificationEndpoint = new("https://client.e2e.invalid/ciba-push");

    private const string NotificationToken = "e2e-client-notification-token";

    private const string RequestedDetails =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";

    private const string BothDetails =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}},{"type":"payment_initiation","actions":["status"],"instructedAmount":{"currency":"EUR","amount":"10.00"}}]""";

    // The second of BothDetails alone: the end user approved the cheaper one.
    private const string ApprovedDetail =
        """[{"type":"payment_initiation","actions":["status"],"instructedAmount":{"currency":"EUR","amount":"10.00"}}]""";

    // RequestedDetails without its amount, which the payment validator throws for
    private const string DetailWithoutAmount =
        """[{"type":"payment_initiation","actions":["initiate"]}]""";

    // RequestedDetails with the amount raised, which the payment validator refuses as wider
    private const string DetailWithAHigherAmount =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"900.00"}}]""";

    private const string DetailRepeatingANestedMember =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"},"remittance":{"reference":"A","reference":"B"}}]""";

    private sealed record CibaClient(string ClientId, string ClientSecret);

    // Dynamic registration is how this host gets a CIBA client. response_types is cleared: it defaults
    // to code (RFC 7591 section 2), which would demand the authorization_code grant too.
    private static async Task<CibaClient> RegisterCibaClientAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            // No redirect_uris: CIBA has no browser leg, and this registration being accepted is part of the proof.
            [RegistrationMembers.ClientName] = $"ciba-{Guid.NewGuid():N}",
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
        });

        return new CibaClient(
            registered[RegistrationResponse.ClientId]!.GetValue<string>(),
            registered[RegistrationResponse.ClientSecret]!.GetValue<string>());
    }

    private static Task<string> InitiateAsync(
        HttpClient client, DiscoveryDocument discovery, CibaClient ciba)
        => InitiateAsync(client, discovery, ciba, authorizationDetails: null, notificationToken: null);

    // Acceptance is asserted so a later assertion cannot pass against a flow that never started.
    private static async Task<string> InitiateAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        CibaClient ciba,
        string? authorizationDetails,
        string? notificationToken)
    {
        var form = new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.BindingMessage] = "e2e-binding",
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            };

        // Omitted rather than sent empty, as a client wanting neither does; the poll tests share this request.
        if (notificationToken is not null)
            form[CibaParameters.ClientNotificationToken] = notificationToken;

        if (authorizationDetails is not null)
            form[CibaParameters.AuthorizationDetails] = authorizationDetails;

        var response = await FormPostHelpers.PostFormAsync(
            client, discovery.BackChannelAuthenticationEndpoint!, form);

        var body = await ReadJsonAsync(response);
        Assert.True(response.IsSuccessStatusCode,
            $"backchannel authentication should start, got {(int)response.StatusCode}: {body}");

        return body[CibaResponse.AuthenticationRequestId]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> RedeemAsync(
        HttpClient client, DiscoveryDocument discovery, CibaClient ciba, string authRequestId) =>
        await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.Ciba,
            [TokenRequest.Parameters.AuthenticationRequestId] = authRequestId,
            [ClientRequest.Parameters.ClientId] = ciba.ClientId,
            [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
        });

    // The polling interval stays the shipped default: each test polls once, which the interval does not
    // delay, so these run the configuration a deployment runs.
    private WebApplicationFactory<Program> CreateCibaHost()
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Replace(ServiceDescriptor
                    .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>())));

    // The recorder replaces the PRIMARY handler, which holds the address validation: an outer one would
    // leave it facing an address no test host owns, so these tests say nothing about that protection.
    private WebApplicationFactory<Program> CreateCibaHost(NotificationRecorder recorder)
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.Replace(ServiceDescriptor
                    .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());

                services
                    .AddHttpClient(BackChannelNotificationTransport.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => recorder);
            }));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static Task<CibaClient> RegisterPushCibaClientAsync(HttpClient client, DiscoveryDocument discovery)
        => RegisterCibaClientWithDetailsAsync(client, discovery, BackchannelTokenDeliveryModes.Push);

    // A poll client is never notified, so it names no notification endpoint.
    private static async Task<CibaClient> RegisterCibaClientWithDetailsAsync(
        HttpClient client, DiscoveryDocument discovery, string deliveryMode)
    {
        var metadata = new JsonObject
        {
            [RegistrationMembers.ClientName] = $"ciba-{deliveryMode}-{Guid.NewGuid():N}",
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.BackChannelTokenDeliveryMode] = deliveryMode,
            [RegistrationMembers.AuthorizationDetailsTypes] =
                new JsonArray(TestConstants.PaymentInitiationType),
        };

        if (deliveryMode != BackchannelTokenDeliveryModes.Poll)
            metadata[RegistrationMembers.BackChannelClientNotificationEndpoint] = NotificationEndpoint.AbsoluteUri;

        var registered = await RegisterClientAsync(client, discovery, metadata);

        return new CibaClient(
            registered[RegistrationResponse.ClientId]!.GetValue<string>(),
            registered[RegistrationResponse.ClientSecret]!.GetValue<string>());
    }

    private static async Task AssertTheRequestCarriesWhatWasAskedFor(
        WebApplicationFactory<Program> host, string authenticationRequestId)
    {
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();

        var stored = await storage.TryGetAsync(TestTenant.Of(host.Services), authenticationRequestId);
        Assert.NotNull(stored);
        Assert.NotEmpty(stored.RequestedAuthorizationDetails ?? []);
    }

    private static async Task StoreAsRequestedAsync(
        WebApplicationFactory<Program> host, string authenticationRequestId, string details)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();

        var stored = await storage.TryGetAsync(TestTenant.Of(host.Services), authenticationRequestId);
        Assert.NotNull(stored);
        stored.RequestedAuthorizationDetails = JsonNode.Parse(details)!.AsArray();

        await storage.UpdateAsync(
            TestTenant.Of(host.Services), authenticationRequestId, stored, TimeSpan.FromMinutes(5));
    }

    // What an integrator does when the user answers. The approved authorization_details replace
    // the grant's, which is the only place a partial answer exists.
    private static async Task CompleteAsync(
        WebApplicationFactory<Program> host, string authenticationRequestId, string grantedDetails)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();

        var stored = await storage.TryGetAsync(TestTenant.Of(host.Services), authenticationRequestId);
        Assert.NotNull(stored);

        var session = new AuthSession(
            Subject: LoginHint,
            SessionId: Guid.NewGuid().ToString("N"),
            AuthenticationTime: scope.ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow(),
            IdentityProvider: "e2e-test");

        var granted = stored.AuthorizedGrant.Context with
        {
            AuthorizationDetails = JsonNode.Parse(grantedDetails)!.AsArray(),
        };

        var completed = stored with { AuthorizedGrant = new AuthorizedGrant(session, granted) };
        completed.Status = BackChannelAuthenticationStatus.Authenticated;

        await scope.ServiceProvider
            .GetRequiredService<IAuthenticationCompletionHandler>()
            .CompleteAsync(TestTenant.Of(host.Services), authenticationRequestId, completed, TimeSpan.FromMinutes(5));
    }

    private static JsonArray ReadAuthorizationDetails(string accessToken)
        => DecodeJwtPayload(accessToken)[IanaClaimTypes.AuthorizationDetails]!.AsArray();

    private sealed record RecordedNotification(
        Uri Endpoint, string? AuthorizationScheme, string? BearerToken, JsonObject Payload);

    // A push client's tokens exist nowhere else once delivery succeeds, so what arrives is kept.
    private sealed class NotificationRecorder : HttpMessageHandler
    {
        private readonly List<RecordedNotification> _received = [];

        public IReadOnlyList<RecordedNotification> Received
        {
            get
            {
                lock (_received) return _received.ToArray();
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null
                ? new JsonObject()
                : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))!.AsObject();

            lock (_received)
            {
                _received.Add(new RecordedNotification(
                    request.RequestUri!,
                    request.Headers.Authorization?.Scheme,
                    request.Headers.Authorization?.Parameter,
                    body));
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
