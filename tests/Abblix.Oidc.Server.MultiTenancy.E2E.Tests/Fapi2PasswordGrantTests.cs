// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Tests.Shared;
using System.Diagnostics.CodeAnalysis;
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
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;
using RegistrationParameters = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// FAPI 2.0 Security Profile section 5.3.2.1 rejects the password grant. The password client is added after startup,
// as a stored registration is, because a tenant declaring it does not start.
public sealed class Fapi2PasswordGrantTests : IAsyncLifetime
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string Globex = "/tenants/globex";
    private const string ClientId = "password-client";
    private const string MachineClientId = "machine-client";
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test redirect_uri a registration names; not a deployment URL.")]
    private const string RedirectUri = "https://client.example.com/callback";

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
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization();
        EveryConsentGiven.Register(builder.Services);
        builder.Services.AddDynamicClientRegistration();
        builder.Services.AddSingleton<IUserCredentialsAuthenticator, EveryUserAuthenticates>();
        builder.Services.EnablePasswordGrant();
        // FAPI 2.0 section 5.4.1 holds the tokens the server signs for itself to PS256, ES256 or EdDSA too
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.RegisterClient;
            options.RequireInitialAccessToken = false;
            // A client registering without a token is given only the sign-in grants unless the host names others
            options.NewClientOptions = options.NewClientOptions with { AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Password] };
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

        _app = builder.Build();
        _app.UseMultiTenancy();
        _app.UseCors();
        _app.UseAuthorization();
        _app.MapOidcEndpoints();
        await _app.StartAsync(TestContext.Current.CancellationToken);

        var clients = _app.Services.GetRequiredService<IClientInfoManager>();
        Assert.True(await clients.TryAddClientAsync(FapiTenant, new RegisteredClient(PasswordClient(), "acme-rat-id")));
        Assert.True(await clients.TryAddClientAsync(PlainTenant, new RegisteredClient(PasswordClient(), "globex-rat-id")));
        Assert.True(await clients.TryAddClientAsync(
            FapiTenant,
            new RegisteredClient(
                PasswordClient(MachineClientId) with { AllowedGrantTypes = [GrantTypes.ClientCredentials] },
                "acme-machine-rat-id")));

        _http = _app.GetTestClient();
        _http.BaseAddress = new Uri(Host);
    }

    public async ValueTask DisposeAsync()
    {
        _http?.Dispose();
        if (_app is not null)
            await _app.DisposeAsync();
    }

    // Everything about this client is admitted by FAPI 2.0 except the grant.
    private static ClientInfo PasswordClient(string clientId = ClientId) => new(clientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        Jwks = new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)]),
        AllowedGrantTypes = [GrantTypes.Password],
        AllowedResponseTypes = [],
        RequireDPoP = true,
        IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
        AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
    };

    // At the FAPI 2.0 tenant the client does not authenticate at all: invalid_client, as for any stored client the
    // profile does not admit.
    [Theory]
    [InlineData(Globex, HttpStatusCode.OK, null)]
    // OAuth 2.1 section 3.2.4: a client not using HTTP Basic is refused invalid_client without a challenge, 400
    [InlineData(Acme, HttpStatusCode.BadRequest, ErrorCodes.InvalidClient)]
    public async Task ThePasswordGrant_IsRefusedAtTheFapi2Tenant(
        string tenant, HttpStatusCode expected, string? expectedError)
    {
        var response = await TokenRequestAsync(tenant, ClientId, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.Password,
            [TokenRequest.Parameters.Username] = "user-1",
            [TokenRequest.Parameters.Password] = "any-password",
        });

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(expectedError, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // The control: the same client with client credentials is issued a token, so the password refusal is the grant's.
    [Fact]
    public async Task TheSameClientWithoutThePasswordGrant_IsIssuedATokenAtTheFapi2Tenant()
    {
        var response = await TokenRequestAsync(Acme, MachineClientId, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private async Task<HttpResponseMessage> TokenRequestAsync(
        string tenant, string clientId, Dictionary<string, string> parameters)
    {
        var endpoint = new Uri(Host + tenant + "/connect/token");
        using var proofKey = new DPoPProofGenerator();
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint);
        request.Headers.Add(HttpRequestHeaders.DPoP, proofKey.BuildProof(HttpMethods.Post, endpoint));
        parameters[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        parameters[ClientRequest.Parameters.ClientAssertion] = await AssertionAsync(Host + tenant, clientId);
        request.Content = new FormUrlEncodedContent(parameters);

        return await _http!.SendAsync(request, TestContext.Current.CancellationToken);
    }

    // OpenID Connect Discovery 1.0 section 3 and RFC 8414 section 2 list the grant types this server supports.
    [Theory]
    [InlineData(Globex, true)]
    [InlineData(Acme, false)]
    public async Task TheDiscoveryDocument_ListsThePasswordGrantOnlyWhereTheTokenEndpointRunsIt(string tenant, bool listed)
    {
        var document = JsonNode.Parse(await _http!.GetStringAsync(
            tenant + "/.well-known/openid-configuration", TestContext.Current.CancellationToken))!;
        var grantTypes = document[ConfigurationResponse.Parameters.GrantTypesSupported]!.AsArray()
            .Select(value => value!.GetValue<string>())
            .ToArray();

        // The grant a client of either tenant can use, so an empty or missing list cannot pass the row that lists none
        Assert.Contains(GrantTypes.AuthorizationCode, grantTypes);
        Assert.Equal(listed, grantTypes.Contains(GrantTypes.Password));
    }

    [Theory]
    [InlineData(Acme, true, HttpStatusCode.BadRequest)]
    [InlineData(Acme, false, HttpStatusCode.Created)]
    [InlineData(Globex, true, HttpStatusCode.Created)]
    public async Task ARegistrationForThePasswordGrant_IsRefusedAtTheFapi2Tenant(
        string tenant, bool password, HttpStatusCode expected)
    {
        var grantTypes = new JsonArray { GrantTypes.AuthorizationCode };
        if (password)
            grantTypes.Add(GrantTypes.Password);

        var registration = new JsonObject
        {
            [RegistrationParameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RegistrationParameters.Jwks] = JsonSerializer.SerializeToNode(
                new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)])),
            [RegistrationParameters.RedirectUris] = new JsonArray { RedirectUri },
            [RegistrationParameters.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationParameters.GrantTypes] = grantTypes,
            [RegistrationParameters.IdTokenSignedResponseAlg] = SigningAlgorithms.PS256,
        };

        var response = await _http!.PostAsync(
            tenant + "/connect/register",
            new StringContent(registration.ToJsonString(), Encoding.UTF8, "application/json"),
            TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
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

    // Takes every credential, so the profile alone decides a request.
    private sealed class EveryUserAuthenticates(TimeProvider timeProvider) : IUserCredentialsAuthenticator
    {
        public Task<Result<AuthorizedGrant, OidcError>> ValidateAsync(
            TenantDefinition tenant, string userName, string password, AuthorizationContext context)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(
                new AuthSession(userName, "session-1", timeProvider.GetUtcNow(), "local"),
                context));
    }
}
