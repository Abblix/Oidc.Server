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
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features;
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

using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

using RegistrationParameters = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

public sealed class Fapi1AdvancedProfileTests : IAsyncLifetime
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string ClientId = "fapi1-client";
    private const string LoginPath = "/login";
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test redirect_uri the client registers; not a deployment URL.")]
    private const string RedirectUri = "https://client.example.com/callback";

    private static readonly RsaJsonWebKey ClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly X509Certificate2 ClientCertificate = CreateCertificate();

    // The test server has no TLS handshake, so this header stands in for the client presenting its certificate.
    private const string PresentsCertificate = "X-Test-Presents-Certificate";

    private static X509Certificate2 CreateCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=fapi1-client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = TimeProvider.System.GetUtcNow();
        return request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
    }

    private static readonly RsaJsonWebKey EncryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);

    private const string Rsa1_5Resource = "https://legacy-api.example.com";

    private const string OaepResource = "https://api.example.com";

    private static ResourceDefinition PublishingAKeyFor(string resource, string keyManagement)
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        key.Algorithm = keyManagement;
        return new ResourceDefinition(new Uri(resource))
        {
            Jwks = new JsonWebKeySet([key.Sanitize(includePrivateKeys: false)]),
        };
    }

    private static readonly TenantDefinition Tenant = new()
    {
        Id = "acme",
        Issuer = new Uri(Host + Acme),
        ClientSecretEncryption = new ClientSecretEncryptionSettings
        {
            Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        },
        DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced,
        Clients = [Client()],
        LoginUri = new Uri(LoginPath, UriKind.Relative),
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        EncryptionKeys = [EncryptionKey],
        Resources =
        [
            PublishingAKeyFor(Rsa1_5Resource, EncryptionAlgorithms.KeyManagement.Rsa1_5),
            PublishingAKeyFor(OaepResource, EncryptionAlgorithms.KeyManagement.RsaOaep256),
        ],
    };

    private WebApplication? _app;
    private HttpClient? _http;
    private readonly EndUser _endUser = new();

    // Signed in only where a test says so: an accepted request without a session reaches the login page, while a
    // refused one shows its error only to a signed-in user (RFC 9700 section 4.11.2).
    private sealed class EndUser : IAuthSessionService
    {
        public bool SignedIn { get; set; }

        private readonly AuthSession _session = new("alice", "session-1", TimeProvider.System.GetUtcNow(), "local");

        public async IAsyncEnumerable<AuthSession> GetAvailableAuthSessions()
        {
            if (SignedIn)
                yield return _session;

            await Task.CompletedTask;
        }

        public Task<AuthSession?> AuthenticateAsync() => Task.FromResult(SignedIn ? _session : null);

        public Task<AuthSessionSignInResult> SignInAsync(AuthSession authSession)
            => Task.FromResult(new AuthSessionSignInResult(authSession, []));

        public Task SignOutAsync() => Task.CompletedTask;
    }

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
        builder.Services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(_endUser));
        builder.Services.AddDynamicClientRegistration();
        // A deployment that opted in to RSA1_5 for its legacy peers, which the profile then forbids its FAPI clients
        builder.Services.AddRsaPkcs1KeyManagement();
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.RegisterClient;
            options.RequireInitialAccessToken = false;
            SignServiceTokensWithPs256(options);
        });
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(Tenant));

        _app = builder.Build();
        _app.Use((context, next) =>
        {
            if (context.Request.Headers.ContainsKey(PresentsCertificate))
                context.Connection.ClientCertificate = ClientCertificate;
            return next();
        });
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
        AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials],
        AllowedResponseTypes = [[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.IdToken]],
        RedirectUris = [new Uri(RedirectUri)],
        // FAPI 1.0 Part 2 asks PKCE only of a pushed request, and these requests go by value
        PkceRequired = false,
        IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
        AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        // FAPI 1.0 Part 2 section 8.2: access tokens are sender-constrained via MTLS only
        TlsClientCertificateBoundAccessTokens = true,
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
    };

    // client_id and response_type are repeated outside the object (RFC 9101 section 5, OpenID Connect Core section 6.1).
    private async Task<HttpResponseMessage> AuthorizeAsync(
        JsonObject parameters,
        string algorithm = SigningAlgorithms.PS256,
        bool addressedToTheIssuer = true,
        string clientId = ClientId,
        string scope = Scopes.OpenId,
        string? keyManagement = null)
    {
        var requestObject = await RequestObjectAsync(parameters, algorithm, addressedToTheIssuer, clientId, keyManagement);

        var query = HttpUtility.ParseQueryString(string.Empty);
        query[AuthorizationRequest.Parameters.ClientId] = clientId;
        query[AuthorizationRequest.Parameters.ResponseType] =
            parameters[AuthorizationRequest.Parameters.ResponseType]!.GetValue<string>();
        query[AuthorizationRequest.Parameters.Scope] = scope;
        query[AuthorizationRequest.Parameters.Request] = requestObject;

        return await _http!.GetAsync(Acme + "/connect/authorize?" + query, TestContext.Current.CancellationToken);
    }

    private async Task<string> RequestObjectAsync(
        JsonObject parameters,
        string algorithm = SigningAlgorithms.PS256,
        bool addressedToTheIssuer = true,
        string clientId = ClientId,
        string? keyManagement = null)
    {
        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = algorithm, KeyId = ClientKey.KeyId },
            Payload =
            {
                Issuer = clientId,
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(5),
            },
        };
        if (addressedToTheIssuer)
            token.Payload.Audiences = [Host + Acme];

        foreach (var (name, value) in parameters)
            token.Payload.Json[name] = value?.DeepClone();

        var creator = _app!.Services.GetRequiredService<IJsonWebTokenCreator>();
        return keyManagement is null
            ? await creator.IssueAsync(token, ClientKey)
            : await creator.IssueAsync(token, ClientKey, EncryptionKey.Sanitize(includePrivateKeys: false), keyManagement);
    }

    private async Task<string> ClientAssertionAsync(string algorithm = SigningAlgorithms.PS256)
    {
        var now = TimeProvider.System.GetUtcNow();
        return await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = algorithm, KeyId = ClientKey.KeyId },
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

    private async Task<HttpResponseMessage> PushAsync(JsonObject parameters)
        => await _http!.PostAsync(
            Acme + "/connect/par",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = ClientId,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(),
                [AuthorizationRequest.Parameters.Request] = await RequestObjectAsync(parameters),
            }),
            TestContext.Current.CancellationToken);

    private static async Task<string?> ErrorOf(HttpResponseMessage response)
    {
        if (response.Headers.Location is { } location)
        {
            var parameters = HttpUtility.ParseQueryString(
                location.IsAbsoluteUri ? location.Query.TrimStart('?') + "&" + location.Fragment.TrimStart('#') : "");

            if (parameters[ResponseParameters.Error] is { } error)
                return error;

            if (parameters[ResponseParameters.Response] is { } wrapped)
            {
                var payload = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(wrapped.Split('.')[1]));
                return JsonNode.Parse(payload)![ResponseParameters.Error]?.GetValue<string>();
            }

            return null;
        }

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return body.HasValue() && JsonNode.Parse(body) is JsonObject json
            ? json[ErrorResponse.Parameters.Error]?.GetValue<string>()
            : null;
    }

    private static async Task AssertSentToLogin(HttpResponseMessage response)
    {
        var location = Assert.IsType<Uri>(response.Headers.Location);
        var path = location.IsAbsoluteUri ? location.AbsolutePath : location.OriginalString.Split('?')[0];
        Assert.True(path.EndsWith(LoginPath, StringComparison.Ordinal), $"{response.StatusCode}, error {await ErrorOf(response)}");
    }

    // The control: this request is accepted, so a refusal of a variant of it is the refusal of what was changed.
    [Fact]
    public async Task TheConformantRequest_IsAccepted()
    {
        await AssertSentToLogin(await AuthorizeAsync(ConformantRequest()));
    }

    // FAPI 1.0 Part 2 section 5.2.2 requires code id_token, or code with response_mode jwt, so plain code is refused.
    [Fact]
    public async Task PlainCode_WithoutTheJwtResponseMode_IsRefused()
    {
        var request = ConformantRequest();
        request.Remove(AuthorizationRequest.Parameters.ResponseMode);

        _endUser.SignedIn = true;

        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorOf(await AuthorizeAsync(request)));
    }

    // FAPI 1.0 Part 1 section 6.2.1 requires x-fapi-interaction-id, even on a UserInfo request refused before its
    // token is read.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AUserInfoRequestRefusedAtBinding_CarriesTheInteractionId(bool clientSendsOne)
    {
        const string interactionId = "c770aef3-6784-41f7-8e0e-ff5f97bddb3a";
        const string accessToken = UserInfoRequest.Parameters.AccessToken;
        using var request = new HttpRequestMessage(
            HttpMethod.Get, $"{Acme}/connect/userinfo?{accessToken}=one&{accessToken}=two");
        if (clientSendsOne)
            request.Headers.Add(HttpRequestHeaders.FapiInteractionId, interactionId);

        var response = await _http!.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.False(response.IsSuccessStatusCode);
        var answered = Assert.Single(response.Headers.GetValues(HttpRequestHeaders.FapiInteractionId));
        if (clientSendsOne)
            Assert.Equal(interactionId, answered);
        else
            Assert.True(Guid.TryParseExact(answered, "D", out _), answered);
    }

    // FAPI 1.0 Part 2 section 5.2.2 requires the request object's aud to be or contain the OP's Issuer Identifier.
    [Fact]
    public async Task ARequestObjectWithoutAudience_IsRefused()
    {
        Assert.Equal(
            ErrorCodes.InvalidRequestObject,
            await ErrorOf(await AuthorizeAsync(ConformantRequest(), addressedToTheIssuer: false)));
    }

    // FAPI 1.0 Part 1 section 5.2.2.2 requires nonce with the openid scope; OpenID Connect Core alone would admit this
    // code request, whose authorization endpoint returns no ID token.
    [Fact]
    public async Task OpenIdScopeWithoutNonce_IsRefused()
    {
        var request = ConformantRequest();
        request.Remove(AuthorizationRequest.Parameters.Nonce);

        _endUser.SignedIn = true;

        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorOf(await AuthorizeAsync(request)));
    }

    // FAPI 1.0 Part 2 section 8.6 admits PS256 or ES256 only, so RS256 is refused although the client's key verifies it.
    [Fact]
    public async Task ARequestObjectSignedRs256_IsRefused()
    {
        Assert.Equal(
            ErrorCodes.InvalidRequestObject,
            await ErrorOf(await AuthorizeAsync(ConformantRequest(), SigningAlgorithms.RS256)));
    }

    // PS256 authenticates and is then refused for its code, which no authorization issued: the control for RS256.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, ErrorCodes.InvalidClient)]
    [InlineData(SigningAlgorithms.PS256, ErrorCodes.InvalidGrant)]
    public async Task TheClientAssertion_IsJudgedByItsAlgorithm(string algorithm, string expectedError)
    {
        var assertion = await ClientAssertionAsync(algorithm);

        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + "/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = "no-such-code",
                [TokenRequest.Parameters.RedirectUri] = RedirectUri,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = assertion,
            }),
        };
        // The profile requires a certificate-bound token, and that is checked before the client is
        request.Headers.Add(PresentsCertificate, "yes");

        var response = await _http!.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(expectedError, await ErrorOf(response));
    }

    private const string DPoPHeader = "DPoP";

    private async Task<string> DPoPProofAsync(HttpMethod method, Uri target, string algorithm = SigningAlgorithms.ES256)
    {
        JsonWebKey key = algorithm == SigningAlgorithms.ES256
            ? JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256)
            : JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, algorithm);
        var proof = new JsonWebToken
        {
            Header = { Algorithm = algorithm, Type = JsonWebTokenTypes.DPoPProof },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                IssuedAt = TimeProvider.System.GetUtcNow(),
            },
        };
        proof.Header.Json[JwtClaimTypes.JsonWebKeyHeader] = JsonSerializer.SerializeToNode(key.Sanitize(includePrivateKeys: false));
        proof.Payload.Json[IanaClaimTypes.Htm] = method.Method;
        proof.Payload.Json[IanaClaimTypes.Htu] = target.AbsoluteUri;

        return await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(proof, key);
    }

    // A client stored after startup escapes the startup check, so the authorization endpoint itself refuses it.
    [Fact]
    public async Task AStoredClientAtTheRs256Defaults_IsRefusedAtTheAuthorizationEndpoint()
    {
        const string storedClientId = "stored-at-the-defaults";
        var stored = Client();
        Assert.True(await _app!.Services.GetRequiredService<IClientInfoManager>().TryAddClientAsync(
            Tenant,
            new RegisteredClient(
                new ClientInfo(storedClientId)
                {
                    TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
                    Jwks = new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)]),
                    AllowedResponseTypes = stored.AllowedResponseTypes,
                    RedirectUris = stored.RedirectUris,
                    PkceRequired = false,
                },
                "registration-access-token-id")));
        var request = ConformantRequest();
        request[AuthorizationRequest.Parameters.ClientId] = storedClientId;

        Assert.Equal(ErrorCodes.UnauthorizedClient, await ErrorOf(await AuthorizeAsync(request, clientId: storedClientId)));
    }

    [Fact]
    public async Task ARegistrationNamingNoAlgorithm_IsGivenOneTheTenantsKeyProduces()
    {
        var response = await _http!.PostAsync(
            Acme + "/connect/register",
            new StringContent(
                new JsonObject
                {
                    [RegistrationParameters.RedirectUris] = new JsonArray { RedirectUri },
                    [RegistrationParameters.ResponseTypes] = new JsonArray { ResponseTypes.Code },
                    [RegistrationParameters.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
                    [RegistrationParameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
                    // FAPI 1.0 Part 2 section 8.2: access tokens are sender-constrained via MTLS only
                    [RegistrationParameters.TlsClientCertificateBoundAccessTokens] = true,
                    [RegistrationParameters.Jwks] = JsonSerializer.SerializeToNode(
                        new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)])),
                }.ToJsonString(),
                Encoding.UTF8,
                "application/json"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var registered = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(
            SigningAlgorithms.PS256,
            registered[RegistrationParameters.IdTokenSignedResponseAlg]!.GetValue<string>());
        Assert.Equal(
            SigningAlgorithms.PS256,
            registered[RegistrationParameters.AuthorizationSignedResponseAlg]!.GetValue<string>());
    }

    // The ES256 row is the control: the same P-256 tenant starts, so the refusal is about the algorithm.
    [Theory]
    [InlineData(SigningAlgorithms.PS256, false)]
    [InlineData(SigningAlgorithms.ES256, true)]
    public async Task ATenantWhoseKeysCannotSignForItsClient_DoesNotStart(string algorithm, bool starts)
    {
        var client = Client();
        client.IdentityTokenSignedResponseAlgorithm = algorithm;
        client.AuthorizationSignedResponseAlgorithm = algorithm;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(SignServiceTokensWithPs256);
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri(Host + Acme),
            ClientSecretEncryption = new ClientSecretEncryptionSettings
            {
                Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            },
            DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced,
            Clients = [client],
            SigningKeys = [JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256)],
        }));
        await using var app = builder.Build();

        var start = await Record.ExceptionAsync(() =>
        {
            app.UseMultiTenancy();
            app.UseCors();
            app.UseAuthorization();
            app.MapOidcEndpoints();
            return app.StartAsync(TestContext.Current.CancellationToken);
        });

        if (starts)
            Assert.Null(start);
        else
            Assert.IsType<Microsoft.Extensions.Options.OptionsValidationException>(start);
    }

    // FAPI 1.0 Part 1 section 5.2.2.3 requires state when the client does not request the openid scope.
    [Theory]
    [InlineData(null, ErrorCodes.InvalidRequest)]
    [InlineData("state-1", null)]
    public async Task WithoutTheOpenIdScope_StateIsRequired(string? state, string? expectedError)
    {
        var request = ConformantRequest();
        request[AuthorizationRequest.Parameters.Scope] = Scopes.Profile;
        request.Remove(AuthorizationRequest.Parameters.Nonce);
        request.Remove(AuthorizationRequest.Parameters.State);
        if (state != null)
            request[AuthorizationRequest.Parameters.State] = state;

        _endUser.SignedIn = expectedError != null;
        var response = await AuthorizeAsync(request, scope: Scopes.Profile);

        if (expectedError == null)
            await AssertSentToLogin(response);
        else
            Assert.Equal(expectedError, await ErrorOf(response));
    }

    // FAPI 1.0 Part 2 section 5.2.2 takes parameters from the signed object only, so a scope sent outside does not
    // count; the pushed case carries a code challenge, so the scope is all it lacks.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARequestObjectNamingNoScope_IsRefused(bool pushed)
    {
        var request = ConformantRequest();
        request.Remove(AuthorizationRequest.Parameters.Scope);

        HttpResponseMessage response;
        if (pushed)
        {
            request[AuthorizationRequest.Parameters.CodeChallenge] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
            request[AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256;
            response = await PushAsync(request);
        }
        else
        {
            response = await AuthorizeAsync(request);
        }

        Assert.Equal(ErrorCodes.InvalidRequestObject, await ErrorOf(response));
    }

    // FAPI 1.0 Part 2 section 5.2.2 requires PKCE with S256 on pushed requests.
    [Theory]
    [InlineData(false, HttpStatusCode.BadRequest)]
    [InlineData(true, HttpStatusCode.Created)]
    public async Task APushedRequest_CarriesAnS256CodeChallenge(bool withChallenge, HttpStatusCode expected)
    {
        var request = ConformantRequest();
        if (withChallenge)
        {
            request[AuthorizationRequest.Parameters.CodeChallenge] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
            request[AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256;
        }

        var response = await PushAsync(request);

        Assert.Equal(expected, response.StatusCode);
        if (!withChallenge)
            Assert.Equal(ErrorCodes.InvalidRequest, await ErrorOf(response));
    }

    // FAPI 1.0 Part 1 section 5.2.2 requires redirect URIs to use the https scheme.
    [Theory]
    [InlineData("http://127.0.0.1:8080/cb", false)]
    [InlineData("https://client.example.com/cb", true)]
    public async Task ATenantDeclaringAnHttpRedirectUri_DoesNotStart(string redirectUri, bool starts)
    {
        var client = Client();
        client.RedirectUris = [new Uri(redirectUri)];
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(SignServiceTokensWithPs256);
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri(Host + Acme),
            ClientSecretEncryption = new ClientSecretEncryptionSettings
            {
                Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            },
            DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced,
            Clients = [client],
            SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        }));
        await using var app = builder.Build();

        var start = await Record.ExceptionAsync(() =>
        {
            app.UseMultiTenancy();
            app.UseCors();
            app.UseAuthorization();
            app.MapOidcEndpoints();
            return app.StartAsync(TestContext.Current.CancellationToken);
        });

        if (starts)
            Assert.Null(start);
        else
            Assert.IsType<Microsoft.Extensions.Options.OptionsValidationException>(start);
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5 for JWE.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, ErrorCodes.InvalidRequestObject)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, null)]
    public async Task ARequestObjectEncryptedWithRsa1_5_IsRefused(string keyManagement, string? expectedError)
    {
        var response = await AuthorizeAsync(ConformantRequest(), keyManagement: keyManagement);

        if (expectedError == null)
            await AssertSentToLogin(response);
        else
            Assert.Equal(expectedError, await ErrorOf(response));
    }

    // FAPI 1.0 Part 2 section 8.2 admits MTLS-bound tokens only, so any DPoP proof is refused; the request without one
    // is refused for its code instead.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, ErrorCodes.InvalidRequest)]
    [InlineData(SigningAlgorithms.ES256, ErrorCodes.InvalidRequest)]
    [InlineData(null, ErrorCodes.InvalidGrant)]
    public async Task ADPoPProof_IsRefused(string? algorithm, string expectedError)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + "/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = "no-such-code",
                [TokenRequest.Parameters.RedirectUri] = RedirectUri,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(),
            }),
        };
        request.Headers.Add(PresentsCertificate, "yes");
        if (algorithm != null)
        {
            request.Headers.Add(
                DPoPHeader, await DPoPProofAsync(HttpMethod.Post, new Uri(Host + Acme + "/connect/token"), algorithm));
        }

        var response = await _http!.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(expectedError, await ErrorOf(response));
    }

    // FAPI 1.0 Part 1 section 5.2.2 requires invalid_client for mismatched client identifiers; the matching id is
    // the control.
    [Theory]
    [InlineData("someone-else", ErrorCodes.InvalidClient)]
    [InlineData(ClientId, ErrorCodes.InvalidGrant)]
    public async Task AMismatchedClientId_IsInvalidClient(string clientId, string expectedError)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + "/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = "no-such-code",
                [TokenRequest.Parameters.RedirectUri] = RedirectUri,
                [ClientRequest.Parameters.ClientId] = clientId,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(),
            }),
        };
        request.Headers.Add(PresentsCertificate, "yes");

        var response = await _http!.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(expectedError, await ErrorOf(response));
    }

    // FAPI 1.0 Part 2 section 8.6 holds service tokens to PS256 or ES256, and the RS256 default stops the tenant
    // starting.
    private static void SignServiceTokensWithPs256(OidcOptions options)
    {
        options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
        options.ServiceTokens.RefreshToken.Signing.Algorithm = SigningAlgorithms.PS256;
        options.ServiceTokens.RegistrationAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
        options.ServiceTokens.InitialAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
    }

    // RFC 8707 section 2: invalid_target covers a resource whose key would encrypt the access token with RSA1_5, which
    // FAPI 1.0 Part 2 section 8.6.1 forbids.
    [Theory]
    [InlineData(Rsa1_5Resource, HttpStatusCode.BadRequest, ErrorCodes.InvalidTarget)]
    [InlineData(OaepResource, HttpStatusCode.OK, null)]
    public async Task AResourceWhoseKeyTheProfileForbids_IsInvalidTarget(
        string resource, HttpStatusCode expectedStatus, string? expectedError)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + "/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [TokenRequest.Parameters.Resource] = resource,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(),
            }),
        };
        request.Headers.Add(PresentsCertificate, "yes");

        var response = await _http!.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.Equal(expectedError, await ErrorOf(response));
    }
}
