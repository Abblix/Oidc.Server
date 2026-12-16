// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Mime;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using DeviceResponse = Abblix.Oidc.Server.Model.DeviceAuthorizationResponse.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 8.1: a pairwise identifier is released only within the client's own sector.
public class PairwiseSectorTests(TestFactory factory) : TestBase(factory)
{
    private const string EndUser = ReachableUserDeviceHandler.Subject;

    // The first client's host, which the second client names in its metadata but does not serve
    private const string SectorRedirectUri = TestConstants.RedirectUri;
    private const string OtherPathInTheSector = "https://client.example.com/second/cb";
    private const string SectorKeysUri = "https://client.example.com/second/keys";
    private const string SectorDocumentUri = "https://client.example.com/sector.json";
    private static readonly Uri LogoutUriOutsideTheSector = new("https://elsewhere.example.net/logout");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_backchannel_authentication_releases_no_identifier_outside_the_sector(bool withRedirectUri)
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var first = await SubjectOfTheFirstClientAsync(client, discovery);

        var metadata = new JsonObject
        {
            [RegistrationMembers.ResponseTypes] = withRedirectUri ? new JsonArray(ResponseTypes.Code) : new JsonArray(),
            [RegistrationMembers.GrantTypes] = withRedirectUri
                ? new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.Ciba)
                : new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
        };
        if (withRedirectUri)
            metadata[RegistrationMembers.RedirectUris] = new JsonArray(OtherPathInTheSector);
        else
            metadata[RegistrationMembers.JwksUri] = SectorKeysUri;

        var second = await RegisterPairwiseAsync(client, discovery, metadata);

        var started = await PostAsync(client, discovery.BackChannelAuthenticationEndpoint!, second, new()
        {
            [CibaParameters.Scope] = Scopes.OpenId,
            [CibaParameters.LoginHint] = EndUser,
        });
        var authRequestId = started[BackChannelAuthenticationSuccess.Parameters.AuthenticationRequestId]!
            .GetValue<string>();

        await ApproveBackChannelRequestAsync(host, authRequestId);

        var tokens = await PostAsync(client, discovery.TokenEndpoint, second, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.Ciba,
            [TokenRequest.Parameters.AuthenticationRequestId] = authRequestId,
        });

        Assert.NotEqual(first, SubjectOf(tokens));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_device_grant_releases_no_identifier_outside_the_sector(bool withSectorIdentifierUri)
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var first = await SubjectOfTheFirstClientAsync(client, discovery);

        var metadata = new JsonObject
        {
            [RegistrationMembers.ResponseTypes] = withSectorIdentifierUri
                ? new JsonArray()
                : new JsonArray(ResponseTypes.Code),
            [RegistrationMembers.GrantTypes] = withSectorIdentifierUri
                ? new JsonArray(GrantTypes.DeviceAuthorization)
                : new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization),
        };
        if (withSectorIdentifierUri)
            metadata[RegistrationMembers.SectorIdentifierUri] = SectorDocumentUri;
        else
            metadata[RegistrationMembers.RedirectUris] = new JsonArray(OtherPathInTheSector);

        var second = await RegisterPairwiseAsync(client, discovery, metadata);

        var started = await PostAsync(client, discovery.DeviceAuthorizationEndpoint!, second, new()
        {
            [DeviceAuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
        });

        using (TestTenant.Enter(host.Services))
        {
            using var scope = host.Services.CreateScope();
            Assert.True(await scope.ServiceProvider.GetRequiredService<IUserCodeVerificationService>().ApproveAsync(
                TestTenant.Of(host.Services),
                started[DeviceResponse.UserCode]!.GetValue<string>(),
                new AuthorizedGrant(
                    Session(scope.ServiceProvider),
                    new AuthorizationContext(second.ClientId, [Scopes.OpenId], null, []))));
        }

        var tokens = await PostAsync(client, discovery.TokenEndpoint, second, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.DeviceAuthorization,
            [TokenRequest.Parameters.DeviceCode] = started[DeviceResponse.DeviceCode]!.GetValue<string>(),
        });

        Assert.NotEqual(first, SubjectOf(tokens));
    }

    [Fact]
    public async Task A_logout_token_sent_outside_the_sector_names_no_identifier()
    {
        var deliveries = new LogoutRecorder();

        // The grant types a new client gets unless the host widens them
        await using var host = CreateHost(deliveries, options =>
            options.NewClientOptions = options.NewClientOptions with { AllowedGrantTypes = null });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var first = await SubjectOfTheFirstClientAsync(client, discovery);

        var second = await RegisterPairwiseAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray(OtherPathInTheSector),
            [RegistrationMembers.BackChannelLogoutUri] = LogoutUriOutsideTheSector.OriginalString,
        });

        // The end user's browser visits the second client's authorization request; the code goes to the sector's host
        var (_, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(second.ClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = OtherPathInTheSector;
        await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        using var asked = await client.GetAsync(discovery.EndSessionEndpoint, TestContext.Current.CancellationToken);
        var confirmation = (await ReadJsonAsync(asked))[ConfirmationRequiredResponse.Parameters.Confirmation]!
            .GetValue<string>();
        using var ended = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.EndSessionEndpoint!, new Dictionary<string, string>
            {
                [EndSessionRequest.Parameters.Confirmation] = confirmation,
            }),
            TestContext.Current.CancellationToken);

        var logoutToken = Assert.Single(deliveries.Received);
        var payload = DecodeJwtPayload(logoutToken);
        Assert.NotNull(payload[IanaClaimTypes.Sid]);
        Assert.NotEqual(first, payload[IanaClaimTypes.Sub]?.GetValue<string>());
    }

    private sealed record Registered(string ClientId, string ClientSecret);

    private static async Task<Registered> RegisterPairwiseAsync(
        HttpClient client, DiscoveryDocument discovery, JsonObject metadata)
    {
        metadata[RegistrationMembers.ClientName] = $"sector-{Guid.NewGuid():N}";
        metadata[RegistrationMembers.SubjectType] = SubjectTypes.Pairwise;
        metadata[RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost;

        var registered = await RegisterClientAsync(client, discovery, metadata);
        return new Registered(
            registered[RegistrationResponse.ClientId]!.GetValue<string>(),
            registered[RegistrationResponse.ClientSecret]!.GetValue<string>());
    }

    // The identifier the first client receives for the end user through the code flow
    private static async Task<string> SubjectOfTheFirstClientAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var first = await RegisterPairwiseAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray(SectorRedirectUri),
        });

        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(first.ClientId, challenge));

        var tokens = await PostAsync(client, discovery.TokenEndpoint, first, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = SectorRedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
        });

        var subject = SubjectOf(tokens);
        Assert.NotEqual(EndUser, subject);
        return subject;
    }

    private static string SubjectOf(JsonObject tokens)
        => DecodeJwtPayload(tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>())[IanaClaimTypes.Sub]!
            .GetValue<string>();

    private static async Task<JsonObject> PostAsync(
        HttpClient client, Uri endpoint, Registered registered, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientId] = registered.ClientId;
        form[ClientRequest.Parameters.ClientSecret] = registered.ClientSecret;

        using var response = await FormPostHelpers.PostFormAsync(client, endpoint, form);
        var body = await ReadJsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{endpoint}: {(int)response.StatusCode} {body}");
        return body;
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static AuthSession Session(IServiceProvider services) => new(
        Subject: EndUser,
        SessionId: Guid.NewGuid().ToString("N"),
        AuthenticationTime: services.GetRequiredService<TimeProvider>().GetUtcNow(),
        IdentityProvider: "e2e-test");

    // What a host does when the end user approves the request on their device
    private static async Task ApproveBackChannelRequestAsync(
        WebApplicationFactory<Program> host, string authenticationRequestId)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();

        var stored = await storage.TryGetAsync(TestTenant.Of(host.Services), authenticationRequestId);
        Assert.NotNull(stored);

        var completed = stored with
        {
            AuthorizedGrant = new AuthorizedGrant(Session(scope.ServiceProvider), stored.AuthorizedGrant.Context),
        };
        completed.Status = BackChannelAuthenticationStatus.Authenticated;

        await scope.ServiceProvider
            .GetRequiredService<IAuthenticationCompletionHandler>()
            .CompleteAsync(TestTenant.Of(host.Services), authenticationRequestId, completed, TimeSpan.FromMinutes(5));
    }

    private WebApplicationFactory<Program> CreateHost(
        LogoutRecorder? deliveries = null, Action<OidcOptions>? configure = null)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.PostConfigure<TestTenantSettings>(tenant => tenant.PairwiseSubject =
                new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });

            // The library's own claims provider, which names the end user to each client as a host's does
            services.Replace(ServiceDescriptor.Scoped<IUserClaimsProvider, UserClaimsProvider>());
            services.Replace(ServiceDescriptor.Singleton<IUserInfoProvider, KnownUser>());
            services.Replace(ServiceDescriptor
                .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());

            services.AddHttpClient(SecureFetchTransport.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => new SectorDocument());
            if (deliveries != null)
            {
                services.AddHttpClient(BackChannelLogoutTransport.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => deliveries);
            }

            if (configure != null)
            {
                services.AddSingleton<IPostConfigureOptions<OidcOptions>>(
                    new PostConfigureOptions<OidcOptions>(Options.DefaultName, configure));
            }
        }));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private sealed class KnownUser : IUserInfoProvider
    {
        public Task<JsonObject?> GetUserInfoAsync(
            TenantDefinition tenant, AuthSession authSession, IEnumerable<string> requestedClaims)
            => Task.FromResult<JsonObject?>(new JsonObject());
    }

    // The sector document the first client's host publishes
    private sealed class SectorDocument : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(request.RequestUri!.AbsoluteUri == SectorDocumentUri
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new[] { SectorRedirectUri }),
                        Encoding.UTF8,
                        MediaTypeNames.Application.Json),
                }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    private sealed class LogoutRecorder : HttpMessageHandler
    {
        private readonly List<string> _received = [];

        public IReadOnlyList<string> Received
        {
            get
            {
                lock (_received) return _received.ToArray();
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var form = System.Web.HttpUtility.ParseQueryString(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            if (request.RequestUri == LogoutUriOutsideTheSector)
            {
                lock (_received) _received.Add(form["logout_token"]!);
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
