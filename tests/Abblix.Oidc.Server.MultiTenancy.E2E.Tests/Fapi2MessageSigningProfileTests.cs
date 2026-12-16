// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Tests.Shared;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using RegistrationParameters = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// Nobody is signed in: an accepted request goes to the login page, and one with prompt=none is answered with an error.
public sealed class Fapi2MessageSigningProfileTests : IAsyncLifetime
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string ClientId = "signing-client";
    private const string LoginPath = "/login";
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test redirect_uri the client registers; not a deployment URL.")]
    private const string RedirectUri = "https://client.example.com/callback";

    // The PKCE challenge of RFC 7636 appendix B
    private const string CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private static readonly RsaJsonWebKey ClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly TenantDefinition Tenant = new()
    {
        Id = "acme",
        Issuer = new Uri(Host + Acme),
        ClientSecretEncryption = new ClientSecretEncryptionSettings
        {
            Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        },
        DefaultSecurityProfile = ClientSecurityProfile.Fapi2MessageSigning,
        Clients = [Client()],
        LoginUri = new Uri(LoginPath, UriKind.Relative),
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
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.RegisterClient;
            options.RequireInitialAccessToken = false;
            options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.RefreshToken.Signing.Algorithm = SigningAlgorithms.PS256;            options.ServiceTokens.RegistrationAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;            options.ServiceTokens.InitialAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
        });
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(Tenant));

        _app = builder.Build();
        _app.UseMultiTenancy();
        _app.UseCors();
        _app.UseAuthorization();
        _app.MapOidcEndpoints();
        await _app.StartAsync(TestContext.Current.CancellationToken);

        _http = _app.GetTestClient();
        _http.BaseAddress = new Uri(Host);
    }

    public async ValueTask DisposeAsync()
    {
        _http?.Dispose();
        if (_app is not null)
            await _app.DisposeAsync();
    }

    private static ClientInfo Client() => new(ClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        Jwks = new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)]),
        AllowedGrantTypes = [GrantTypes.AuthorizationCode],
        AllowedResponseTypes = [[ResponseTypes.Code]],
        RedirectUris = [new Uri(RedirectUri)],
        IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
        AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
    };

    private static JsonObject ConformantRequest() => new()
    {
        [AuthorizationRequest.Parameters.ClientId] = ClientId,
        [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
        [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.Jwt,
        [AuthorizationRequest.Parameters.RedirectUri] = RedirectUri,
        [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
        [AuthorizationRequest.Parameters.State] = "state-1",
        [AuthorizationRequest.Parameters.Nonce] = "nonce-1",
        [AuthorizationRequest.Parameters.CodeChallenge] = CodeChallenge,
        [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
    };

    // Typed as FAPI 2.0 Message Signing section 5.3.1 has the server accept
    private async Task<string> RequestObjectAsync(
        JsonObject parameters,
        bool addressedToTheIssuer = true,
        TimeSpan? notBeforeAgo = null,
        TimeSpan? lifetime = null)
    {
        var notBefore = TimeProvider.System.GetUtcNow() - (notBeforeAgo ?? TimeSpan.Zero);
        var token = new JsonWebToken
        {
            Header =
            {
                Algorithm = SigningAlgorithms.PS256,
                KeyId = ClientKey.KeyId,
                Type = JsonWebTokenTypes.RequestObject,
            },
            Payload =
            {
                Issuer = ClientId,
                IssuedAt = notBefore,
                NotBefore = notBefore,
                ExpiresAt = notBefore + (lifetime ?? TimeSpan.FromMinutes(5)),
            },
        };
        if (addressedToTheIssuer)
            token.Payload.Audiences = [Host + Acme];

        foreach (var (name, value) in parameters)
            token.Payload.Json[name] = value?.DeepClone();

        return await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, ClientKey);
    }

    private async Task<string> ClientAssertionAsync()
    {
        var now = TimeProvider.System.GetUtcNow();
        return await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.PS256, KeyId = ClientKey.KeyId },
                Payload =
                {
                    Issuer = ClientId,
                    Subject = ClientId,
                    Audiences = [Host + Acme],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            ClientKey);
    }

    private async Task<HttpResponseMessage> PushAsync(string? requestObject, JsonObject? plainParameters = null)
    {
        var form = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = ClientId,
            [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
            [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(),
        };

        if (requestObject is not null)
            form[AuthorizationRequest.Parameters.Request] = requestObject;

        foreach (var (name, value) in plainParameters ?? [])
            form[name] = value!.GetValue<string>();

        return await _http!.PostAsync(
            Acme + "/connect/par", new FormUrlEncodedContent(form), TestContext.Current.CancellationToken);
    }

    private async Task<HttpResponseMessage> PushAndAuthorizeAsync(JsonObject parameters)
    {
        var pushed = await PushAsync(await RequestObjectAsync(parameters));
        Assert.Equal(HttpStatusCode.Created, pushed.StatusCode);

        var body = JsonNode.Parse(await pushed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        var query = HttpUtility.ParseQueryString(string.Empty);
        query[AuthorizationRequest.Parameters.ClientId] = ClientId;
        query[AuthorizationRequest.Parameters.RequestUri] =
            body[PushedAuthorizationResponse.Parameters.RequestUri]!.GetValue<string>();

        return await _http!.GetAsync(Acme + "/connect/authorize?" + query, TestContext.Current.CancellationToken);
    }

    private static async Task<string?> ErrorOf(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return body.HasValue() && JsonNode.Parse(body) is JsonObject json
            ? json[ErrorResponse.Parameters.Error]?.GetValue<string>()
            : null;
    }

    // The control: this push is accepted, so a refusal of a variant of it is the refusal of what was changed.
    [Fact]
    public async Task TheConformantPush_IsAccepted()
    {
        var response = await PushAndAuthorizeAsync(ConformantRequest());

        var location = Assert.IsType<Uri>(response.Headers.Location);
        var path = location.IsAbsoluteUri ? location.AbsolutePath : location.OriginalString.Split('?')[0];
        Assert.EndsWith(LoginPath, path, StringComparison.Ordinal);
    }

    // FAPI 2.0 Message Signing section 5.3.1 requires signed request objects at PAR, so plain parameters are refused.
    [Fact]
    public async Task APushInPlainParameters_IsRefused()
    {
        var response = await PushAsync(requestObject: null, ConformantRequest());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorOf(response));
    }

    // FAPI 2.0 Message Signing section 5.3.1 requires aud to be or contain the authorization server's issuer.
    [Fact]
    public async Task ARequestObjectWithoutAudience_IsRefused()
    {
        var response = await PushAsync(await RequestObjectAsync(ConformantRequest(), addressedToTheIssuer: false));

        Assert.Equal(ErrorCodes.InvalidRequestObject, await ErrorOf(response));
    }

    // FAPI 2.0 Message Signing section 5.3.1 admits an nbf no more than 60 minutes in the past.
    [Theory]
    [InlineData(61, HttpStatusCode.BadRequest)]
    [InlineData(59, HttpStatusCode.Created)]
    public async Task TheRequestObjectNotBefore_IsWithinAnHour(int minutesAgo, HttpStatusCode expected)
    {
        var requestObject = await RequestObjectAsync(
            ConformantRequest(),
            notBeforeAgo: TimeSpan.FromMinutes(minutesAgo),
            lifetime: TimeSpan.FromMinutes(minutesAgo + 1));

        var response = await PushAsync(requestObject);

        Assert.Equal(expected, response.StatusCode);
    }

    // FAPI 2.0 Message Signing section 5.3.1 limits exp to 60 minutes after nbf.
    [Theory]
    [InlineData(61, HttpStatusCode.BadRequest)]
    [InlineData(60, HttpStatusCode.Created)]
    public async Task TheRequestObjectLifetime_IsAnHourAtMost(int minutes, HttpStatusCode expected)
    {
        var response = await PushAsync(
            await RequestObjectAsync(ConformantRequest(), lifetime: TimeSpan.FromMinutes(minutes)));

        Assert.Equal(expected, response.StatusCode);
    }

    // FAPI 2.0 Message Signing section 5.4.1 requires JARM responses, so a plain response mode, or none, is refused.
    [Theory]
    [InlineData(ResponseModes.Query, ErrorCodes.InvalidRequest)]
    [InlineData(null, ErrorCodes.InvalidRequest)]
    [InlineData(ResponseModes.Jwt, null)]
    [InlineData(ResponseModes.QueryJwt, null)]
    [InlineData(ResponseModes.FormPostJwt, null)]
    public async Task OnlyAJarmResponseMode_IsAccepted(string? responseMode, string? expectedError)
    {
        var request = ConformantRequest();
        request[AuthorizationRequest.Parameters.ResponseMode] = responseMode;
        if (responseMode is null)
            request.Remove(AuthorizationRequest.Parameters.ResponseMode);

        var response = await PushAsync(await RequestObjectAsync(request));

        Assert.Equal(expectedError, await ErrorOf(response));
    }

    // FAPI 2.0 Message Signing section 5.3.3: a client registering only plain response_modes could send no request
    // that section 5.4.1 admits.
    [Theory]
    [InlineData(ResponseModes.Query, HttpStatusCode.BadRequest)]
    [InlineData(ResponseModes.QueryJwt, HttpStatusCode.Created)]
    public async Task ARegistrationsResponseModes_IncludeAJarmMode(string responseMode, HttpStatusCode expected)
    {
        var response = await _http!.PostAsync(
            Acme + "/connect/register",
            new StringContent(
                new JsonObject
                {
                    [RegistrationParameters.RedirectUris] = new JsonArray { RedirectUri },
                    [RegistrationParameters.ResponseTypes] = new JsonArray { ResponseTypes.Code },
                    [RegistrationParameters.ResponseModes] = new JsonArray { responseMode },
                    [RegistrationParameters.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
                    [RegistrationParameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
                    [RegistrationParameters.Jwks] = JsonSerializer.SerializeToNode(
                        new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)])),
                }.ToJsonString(),
                Encoding.UTF8,
                "application/json"),
            TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        if (expected == HttpStatusCode.BadRequest)
        {
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
            return;
        }

        Assert.Equal(
            [responseMode],
            body[RegistrationParameters.ResponseModes]!.AsArray().Select(mode => mode!.GetValue<string>()));
    }

    // JARM section 2.3.1 puts everything in one signed response parameter, errors included (section 2.4), and FAPI 2.0
    // carries iss (RFC 9207) only inside that JWT.
    [Fact]
    public async Task TheResponse_IsASignedJwtCarryingTheIssuer()
    {
        var request = ConformantRequest();
        request[AuthorizationRequest.Parameters.Prompt] = Prompts.None;

        var response = await PushAndAuthorizeAsync(request);

        var location = Assert.IsType<Uri>(response.Headers.Location);
        Assert.StartsWith(RedirectUri, location.OriginalString, StringComparison.Ordinal);
        var parameters = HttpUtility.ParseQueryString(location.Query);
        Assert.Equal([ResponseParameters.Response], parameters.AllKeys);

        var parts = parameters[ResponseParameters.Response]!.Split('.');
        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0])))!;
        var payload = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[1])))!;
        Assert.Equal(SigningAlgorithms.PS256, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
        Assert.Equal(Host + Acme, payload[JwtClaimTypes.Issuer]!.GetValue<string>());
        Assert.Equal(ErrorCodes.LoginRequired, payload[ResponseParameters.Error]!.GetValue<string>());
    }
}
