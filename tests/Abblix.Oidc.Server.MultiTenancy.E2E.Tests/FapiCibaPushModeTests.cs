// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Tests.Shared;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using RegistrationParameters = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// FAPI CIBA section 5.2.2 forbids push mode, whose tokens no token request binds. The push client is added after
// startup, as a stored registration is, because a tenant declaring it does not start.
public sealed class FapiCibaPushModeTests : IAsyncLifetime
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string Globex = "/tenants/globex";
    private const string AuthorizePath = "/connect/bc-authorize";
    private const string PushClientId = "push-client";
    private const string PingClientId = "ping-client";
    private const string LoginHint = "alice";
    private const string NotificationToken = "notification-token-1";

    private static readonly Uri NotificationEndpoint = new("https://client.example.com/ciba");

    private static readonly RsaJsonWebKey ClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly TenantDefinition FapiTenant = new()
    {
        Id = "acme",
        Issuer = new Uri(Host + Acme),
        ClientSecretEncryption = new ClientSecretEncryptionSettings
        {
            Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        },
        DefaultSecurityProfile = ClientSecurityProfile.Fapi2,
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
    };

    private static readonly TenantDefinition PlainTenant = new()
    {
        Id = "globex",
        Issuer = new Uri(Host + Globex),
        ClientSecretEncryption = new ClientSecretEncryptionSettings
        {
            Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        },
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
    };

    private WebApplication? _app;
    private HttpClient? _http;

    public async ValueTask InitializeAsync()
    {
        await TestLicense.Loaded;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        EveryConsentGiven.Register(builder.Services);
        builder.Services.AddDynamicClientRegistration();
        builder.Services.AddBackChannelAuthentication();
        // FAPI 2.0 section 5.4.1 holds the tokens the server signs for itself to PS256, ES256 or EdDSA too
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints =
                OidcEndpoints.Base | OidcEndpoints.BackChannelAuthentication | OidcEndpoints.RegisterClient;
            options.RequireInitialAccessToken = false;
            // A client registering without a token is given only the sign-in grants unless the host names others
            options.NewClientOptions = options.NewClientOptions with { AllowedGrantTypes = [GrantTypes.Ciba] };
            options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.RefreshToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.RegistrationAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.InitialAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
        });
        builder.Services.Configure<OidcOptions>(options =>
        {
            options.Tenants.Add(FapiTenant);
            options.Tenants.Add(PlainTenant);
        });
        builder.Services.Replace(
            ServiceDescriptor.Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());

        _app = builder.Build();
        _app.UseMultiTenancy();
        _app.UseCors();
        _app.MapOidcEndpoints();
        await _app.StartAsync(TestContext.Current.CancellationToken);

        var clients = _app.Services.GetRequiredService<IClientInfoManager>();
        Assert.True(await clients.TryAddClientAsync(
            FapiTenant,
            new RegisteredClient(CibaClient(PushClientId, BackchannelTokenDeliveryModes.Push), "acme-push-rat-id")));
        Assert.True(await clients.TryAddClientAsync(
            FapiTenant,
            new RegisteredClient(CibaClient(PingClientId, BackchannelTokenDeliveryModes.Ping), "acme-ping-rat-id")));
        Assert.True(await clients.TryAddClientAsync(
            PlainTenant,
            new RegisteredClient(CibaClient(PushClientId, BackchannelTokenDeliveryModes.Push), "globex-push-rat-id")));

        _http = _app.GetTestClient();
        _http.BaseAddress = new Uri(Host);
    }

    public async ValueTask DisposeAsync()
    {
        _http?.Dispose();
        if (_app is not null)
            await _app.DisposeAsync();
    }

    // Everything about this client is admitted by FAPI 2.0 except, for push, its delivery mode.
    private static ClientInfo CibaClient(string clientId, string deliveryMode) => new(clientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        Jwks = new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)]),
        AllowedGrantTypes = [GrantTypes.Ciba],
        AllowedResponseTypes = [],
        BackChannelTokenDeliveryMode = deliveryMode,
        BackChannelClientNotificationEndpoint = NotificationEndpoint,
        IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
        AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
    };

    // Ping is the control, so the push refusal is the delivery mode's. The push client does not authenticate at the
    // FAPI 2.0 tenant at all, so no request of it is stored and nothing is ever pushed.
    [Theory]
    [InlineData(Globex, PushClientId, HttpStatusCode.OK, null)]
    [InlineData(Acme, PushClientId, HttpStatusCode.Unauthorized, ErrorCodes.InvalidClient)]
    [InlineData(Acme, PingClientId, HttpStatusCode.OK, null)]
    public async Task ThePushMode_IsRefusedAtTheFapi2Tenant(
        string tenant, string clientId, HttpStatusCode expected, string? expectedError)
    {
        using var response = await _http!.PostAsync(
            tenant + AuthorizePath,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.ClientNotificationToken] = NotificationToken,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await AssertionAsync(Host + tenant, clientId),
            }),
            TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(expected == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, JsonNode.Parse(body)![ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // CIBA Core 1.0 section 4 has the discovery document list "one or more of" the modes.
    [Theory]
    [InlineData(Globex, true)]
    [InlineData(Acme, false)]
    public async Task TheDiscoveryDocument_ListsThePushModeOnlyWhereAClientCanUseIt(string tenant, bool listed)
    {
        var document = JsonNode.Parse(await _http!.GetStringAsync(
            tenant + "/.well-known/openid-configuration", TestContext.Current.CancellationToken))!;
        var deliveryModes = document[ConfigurationResponse.Parameters.BackchannelTokenDeliveryModesSupported]!.AsArray()
            .Select(value => value!.GetValue<string>())
            .ToArray();

        // The mode a client of either tenant can use, so an empty or missing list cannot pass the row that lists none
        Assert.Contains(BackchannelTokenDeliveryModes.Poll, deliveryModes);
        Assert.Equal(listed, deliveryModes.Contains(BackchannelTokenDeliveryModes.Push));
    }

    [Theory]
    [InlineData(Acme, BackchannelTokenDeliveryModes.Push, HttpStatusCode.BadRequest)]
    [InlineData(Acme, BackchannelTokenDeliveryModes.Ping, HttpStatusCode.Created)]
    [InlineData(Globex, BackchannelTokenDeliveryModes.Push, HttpStatusCode.Created)]
    public async Task ARegistrationInThePushMode_IsRefusedAtTheFapi2Tenant(
        string tenant, string deliveryMode, HttpStatusCode expected)
    {
        var registration = new JsonObject
        {
            [RegistrationParameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RegistrationParameters.Jwks] = JsonSerializer.SerializeToNode(
                new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)])),
            [RegistrationParameters.ResponseTypes] = new JsonArray(),
            [RegistrationParameters.GrantTypes] = new JsonArray { GrantTypes.Ciba },
            [RegistrationParameters.BackChannelTokenDeliveryMode] = deliveryMode,
            [RegistrationParameters.BackChannelClientNotificationEndpoint] = NotificationEndpoint.OriginalString,
            [RegistrationParameters.IdTokenSignedResponseAlg] = SigningAlgorithms.PS256,
        };

        var response = await _http!.PostAsync(
            tenant + "/connect/register",
            new StringContent(registration.ToJsonString(), Encoding.UTF8, "application/json"),
            TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(expected == response.StatusCode, $"{response.StatusCode}: {body}");
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // FAPI 2.0 Security Profile section 5.3.2.1 requires the assertion's aud to be the issuer as a string.
    private async Task<string> AssertionAsync(string issuer, string clientId)
    {
        var now = TimeProvider.System.GetUtcNow();
        return await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.PS256, KeyId = ClientKey.KeyId },
                Payload =
                {
                    Issuer = clientId,
                    Subject = clientId,
                    Audiences = [issuer],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            ClientKey);
    }

    private sealed class ReachableUserDeviceHandler(TimeProvider clock) : IUserDeviceAuthenticationHandler
    {
        public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
            TenantDefinition tenant,
            ValidBackChannelAuthenticationRequest request)
            => Task.FromResult<Result<AuthSession, OidcError>>(new AuthSession(
                request.Model.LoginHint!, Guid.NewGuid().ToString("N"), clock.GetUtcNow(), "local"));
    }
}
