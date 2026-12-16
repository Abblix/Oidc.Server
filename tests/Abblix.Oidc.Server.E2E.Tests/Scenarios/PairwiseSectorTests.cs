// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Mime;
using System.Security.Cryptography;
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
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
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
using Xunit;
using BackChannelRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using DeviceRequest = Abblix.Oidc.Server.Model.DeviceAuthorizationRequest;
using StoredDeviceRequest = Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationRequest;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 8.1: a pairwise identifier is released only within the client's own sector.
public class PairwiseSectorTests(TestFactory factory) : TestBase(factory)
{
    private const string EndUser = ReachableUserDeviceHandler.Subject;
    private const string Secret = TestConstants.ConfidentialClientSecret;

    // The first client's host, which the second client names in its metadata but does not serve
    private const string SectorHost = "client.example.com";
    private const string SectorRedirectUri = TestConstants.RedirectUri;
    private const string OtherPathInTheSector = "https://client.example.com/second/cb";
    private const string SectorKeysUri = "https://client.example.com/second/keys";
    private const string SectorDocumentUri = "https://client.example.com/sector.json";
    private static readonly Uri LogoutUriOutsideTheSector = new("https://elsewhere.example.net/logout");

    public enum Shape
    {
        CibaWithARedirectUri,
        CibaWithAKeySetUri,
        DeviceWithASectorDocument,
        DeviceWithARedirectUri,
        LogoutOutsideTheSector,
    }

    [Theory]
    [InlineData(Shape.CibaWithARedirectUri)]
    [InlineData(Shape.CibaWithAKeySetUri)]
    [InlineData(Shape.DeviceWithASectorDocument)]
    [InlineData(Shape.DeviceWithARedirectUri)]
    [InlineData(Shape.LogoutOutsideTheSector)]
    public async Task The_registration_that_would_obtain_the_identifier_is_refused(Shape shape)
    {
        var fetches = new SectorDocument();
        await using var host = CreateHost(fetches);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        await SubjectOfTheFirstClientAsync(client, discovery);

        var metadata = RegistrationOf(shape);
        metadata[RegistrationMembers.ClientName] = $"sector-{Guid.NewGuid():N}";
        metadata[RegistrationMembers.SubjectType] = SubjectTypes.Pairwise;
        metadata[RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost;

        using var response = await client.PostAsync(
            discovery.RegistrationEndpoint,
            new StringContent(metadata.ToJsonString(), Encoding.UTF8, MediaTypeNames.Application.Json),
            TestContext.Current.CancellationToken);

        await AssertRefusedAsync(response, ErrorCodes.InvalidClientMetadata);
        Assert.Empty(fetches.Requested);
    }

    // A client the server stored before refusing its registration is refused where it asks for the identifier
    [Theory]
    [InlineData(Shape.CibaWithARedirectUri)]
    [InlineData(Shape.CibaWithAKeySetUri)]
    public async Task A_stored_client_starts_and_redeems_no_backchannel_authentication(Shape shape)
    {
        await using var host = CreateHost(new SectorDocument());
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        await SubjectOfTheFirstClientAsync(client, discovery);
        var second = await StoreAsync(host, StoredClientOf(shape));

        using var started = await PostAsync(client, discovery.BackChannelAuthenticationEndpoint!, second, new()
        {
            [CibaParameters.Scope] = Scopes.OpenId,
            [CibaParameters.LoginHint] = EndUser,
        });
        await AssertRefusedAsync(started, ErrorCodes.UnauthorizedClient);

        var approved = await StoreApprovedBackChannelRequestAsync(host, second);
        using var redeemed = await PostAsync(client, discovery.TokenEndpoint, second, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.Ciba,
            [TokenRequest.Parameters.AuthenticationRequestId] = approved,
        });
        await AssertRefusedAsync(redeemed, ErrorCodes.UnauthorizedClient);
    }

    [Theory]
    [InlineData(Shape.DeviceWithASectorDocument)]
    [InlineData(Shape.DeviceWithARedirectUri)]
    public async Task A_stored_client_starts_and_redeems_no_device_grant(Shape shape)
    {
        await using var host = CreateHost(new SectorDocument());
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        await SubjectOfTheFirstClientAsync(client, discovery);
        var second = await StoreAsync(host, StoredClientOf(shape));

        using var started = await PostAsync(client, discovery.DeviceAuthorizationEndpoint!, second, new()
        {
            [DeviceRequest.Parameters.Scope] = Scopes.OpenId,
        });
        await AssertRefusedAsync(started, ErrorCodes.UnauthorizedClient);

        var approved = await StoreApprovedDeviceCodeAsync(host, second);
        using var redeemed = await PostAsync(client, discovery.TokenEndpoint, second, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.DeviceAuthorization,
            [TokenRequest.Parameters.DeviceCode] = approved,
        });
        await AssertRefusedAsync(redeemed, ErrorCodes.UnauthorizedClient);
    }

    [Fact]
    public async Task A_stored_clients_logout_token_outside_the_sector_names_no_identifier()
    {
        var deliveries = new LogoutRecorder();

        // The grant types a new client gets unless the host widens them
        await using var host = CreateHost(new SectorDocument(), deliveries, options =>
            options.NewClientOptions = options.NewClientOptions with { AllowedGrantTypes = null });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        await SubjectOfTheFirstClientAsync(client, discovery);
        var second = await StoreAsync(host, StoredClientOf(Shape.LogoutOutsideTheSector));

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

        var payload = DecodeJwtPayload(Assert.Single(deliveries.Received));
        Assert.NotNull(payload[IanaClaimTypes.Sid]);
        Assert.Null(payload[IanaClaimTypes.Sub]);
    }

    private static JsonObject RegistrationOf(Shape shape) => shape switch
    {
        Shape.CibaWithARedirectUri => new()
        {
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.Ciba),
            [RegistrationMembers.RedirectUris] = new JsonArray(OtherPathInTheSector),
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
        },
        Shape.CibaWithAKeySetUri => new()
        {
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.JwksUri] = SectorKeysUri,
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
        },
        Shape.DeviceWithASectorDocument => new()
        {
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.DeviceAuthorization),
            [RegistrationMembers.SectorIdentifierUri] = SectorDocumentUri,
        },
        Shape.DeviceWithARedirectUri => new()
        {
            [RegistrationMembers.GrantTypes] =
                new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization),
            [RegistrationMembers.RedirectUris] = new JsonArray(OtherPathInTheSector),
        },
        Shape.LogoutOutsideTheSector => new()
        {
            [RegistrationMembers.RedirectUris] = new JsonArray(OtherPathInTheSector),
            [RegistrationMembers.BackChannelLogoutUri] = LogoutUriOutsideTheSector.OriginalString,
        },
        _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, null),
    };

    // What a registration of each shape left in the store: the sector it computed beside the metadata it kept
    private static ClientInfo StoredClientOf(Shape shape)
    {
        var client = new ClientInfo($"stored-{Guid.NewGuid():N}")
        {
            ClientSecrets = [new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(Secret)) }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = SectorHost,
            PkceRequired = true,
        };

        return shape switch
        {
            Shape.CibaWithARedirectUri => client with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Ciba],
                RedirectUris = [new Uri(OtherPathInTheSector)],
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
            },
            Shape.CibaWithAKeySetUri => client with
            {
                AllowedGrantTypes = [GrantTypes.Ciba],
                JwksUri = new Uri(SectorKeysUri),
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
            },
            Shape.DeviceWithASectorDocument => client with
            {
                AllowedGrantTypes = [GrantTypes.DeviceAuthorization],
                SectorIdentifierUri = new Uri(SectorDocumentUri),
            },
            Shape.DeviceWithARedirectUri => client with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization],
                RedirectUris = [new Uri(OtherPathInTheSector)],
            },
            Shape.LogoutOutsideTheSector => client with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                RedirectUris = [new Uri(OtherPathInTheSector)],
                BackChannelLogout = new BackChannelLogoutOptions(LogoutUriOutsideTheSector),
            },
            _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, null),
        };
    }

    private static async Task<ClientInfo> StoreAsync(WebApplicationFactory<Program> host, ClientInfo client)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var clients = scope.ServiceProvider.GetRequiredService<IClientInfoManager>();
        Assert.True(await clients.TryAddClientAsync(
            TestTenant.Of(host.Services), new RegisteredClient(client, Guid.NewGuid().ToString("N"))));
        return client;
    }

    // The identifier the first client receives for the end user through the code flow
    private static async Task<string> SubjectOfTheFirstClientAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray(SectorRedirectUri),
            [RegistrationMembers.SubjectType] = SubjectTypes.Pairwise,
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
        });
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();

        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(clientId, challenge));

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = SectorRedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] =
                registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>(),
        });

        var subject = DecodeJwtPayload(tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>())
            [IanaClaimTypes.Sub]!.GetValue<string>();
        Assert.NotEqual(EndUser, subject);
        return subject;
    }

    private static Task<HttpResponseMessage> PostAsync(
        HttpClient client, Uri endpoint, ClientInfo authenticating, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientId] = authenticating.ClientId;
        form[ClientRequest.Parameters.ClientSecret] = Secret;
        return FormPostHelpers.PostFormAsync(client, endpoint, form);
    }

    private static async Task AssertRefusedAsync(HttpResponseMessage response, string error)
    {
        var body = await ReadJsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
        Assert.Equal(error, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static AuthorizedGrant GrantTo(IServiceProvider services, ClientInfo client) => new(
        new AuthSession(
            Subject: EndUser,
            SessionId: Guid.NewGuid().ToString("N"),
            AuthenticationTime: services.GetRequiredService<TimeProvider>().GetUtcNow(),
            IdentityProvider: "e2e-test"),
        new AuthorizationContext(client.ClientId, [Scopes.OpenId], null, []));

    private static async Task<string> StoreApprovedBackChannelRequestAsync(
        WebApplicationFactory<Program> host, ClientInfo client)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var services = scope.ServiceProvider;

        var request = new BackChannelRequest(
            GrantTo(services, client), services.GetRequiredService<TimeProvider>().GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };

        return await services.GetRequiredService<IBackChannelRequestStorage>()
            .StoreAsync(TestTenant.Of(host.Services), request, TimeSpan.FromMinutes(5));
    }

    private static async Task<string> StoreApprovedDeviceCodeAsync(
        WebApplicationFactory<Program> host, ClientInfo client)
    {
        using var tenant = TestTenant.Enter(host.Services);
        using var scope = host.Services.CreateScope();
        var services = scope.ServiceProvider;

        var deviceCode = Guid.NewGuid().ToString("N");
        var request = new StoredDeviceRequest(
            client.ClientId, [Scopes.OpenId], null, Guid.NewGuid().ToString("N"))
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantTo(services, client),
        };

        await services.GetRequiredService<IDeviceAuthorizationStorage>()
            .StoreAsync(TestTenant.Of(host.Services), deviceCode, request, TimeSpan.FromMinutes(5));
        return deviceCode;
    }

    private WebApplicationFactory<Program> CreateHost(
        SectorDocument fetches, LogoutRecorder? deliveries = null, Action<OidcOptions>? configure = null)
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
                .ConfigurePrimaryHttpMessageHandler(() => fetches);
            if (deliveries != null)
            {
                services.AddHttpClient(BackChannelLogoutTransport.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => deliveries);
            }

            if (configure != null)
                services.PostConfigure(configure);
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
        private readonly List<Uri> _requested = [];

        public IReadOnlyList<Uri> Requested
        {
            get
            {
                lock (_requested) return _requested.ToArray();
            }
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (_requested) _requested.Add(request.RequestUri!);

            return Task.FromResult(request.RequestUri!.AbsoluteUri == SectorDocumentUri
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new[] { SectorRedirectUri }),
                        Encoding.UTF8,
                        MediaTypeNames.Application.Json),
                }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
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
