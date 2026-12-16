// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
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

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// CIBA Core 1.0 section 7.2 authenticates the client before validating its signed request, so even the decryption
// layer is judged by that client's profile: FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5.
public sealed class CibaRequestObjectProfileTests : IAsyncLifetime
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string AuthorizePath = "/connect/bc-authorize";
    private const string FapiClientId = "fapi-ciba-client";
    private const string PlainClientId = "plain-ciba-client";
    private const string PublicClientId = "public-browser-client";
    private const string LoginHint = "alice";

    private static readonly RsaJsonWebKey ClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    // The clients publish it too, so an HS256 request object verifies and is refused only for being symmetric.
    private static readonly OctetJsonWebKey SharedKey = JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS256);

    private static readonly RsaJsonWebKey EncryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);

    private readonly DecryptionKeyReads _decryptionKeyReads = new();
    private WebApplication? _app;
    private HttpClient? _http;

    private static readonly TenantDefinition Tenant = new()
    {
        Id = "acme",
        Issuer = new Uri(Host + Acme),
        Clients =
        [
            Client(FapiClientId, ClientSecurityProfile.Fapi1Advanced),
            Client(PlainClientId, null),
            new ClientInfo(PublicClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
                AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                AllowedResponseTypes = [[ResponseTypes.Code]],
                RedirectUris = [new Uri("https://spa.example.com/callback")],
            },
        ],
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        EncryptionKeys = [EncryptionKey],
    };

    private static ClientInfo Client(string clientId, ClientSecurityProfile? profile) => new(clientId)
    {
        SecurityProfile = profile,
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        Jwks = new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false), SharedKey]),
        AllowedGrantTypes = [GrantTypes.Ciba],
        AllowedResponseTypes = [],
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
        AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        // FAPI 1.0 Part 2 section 8.2: access tokens are sender-constrained via MTLS only
        TlsClientCertificateBoundAccessTokens = true,
    };

    public async ValueTask InitializeAsync()
    {
        await TestLicense.Loaded;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddBackChannelAuthentication();
        // A deployment that opted in to RSA1_5 for its legacy peers, which the profile then forbids its FAPI clients
        builder.Services.AddRsaPkcs1KeyManagement();
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.BackChannelAuthentication;
            // FAPI 1.0 Part 2 section 8.6 holds what the server signs to PS256 or ES256
            options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.RefreshToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.RegistrationAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
            options.ServiceTokens.InitialAccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
        });
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(Tenant));
        builder.Services.Replace(
            ServiceDescriptor.Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());
        builder.Services.AddSingleton(_decryptionKeyReads);
        builder.Services.Decorate<IAuthServiceKeysProvider, CountingDecryptionKeys>();

        _app = builder.Build();
        _app.UseMultiTenancy();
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

    // The FAPI client's RSA-OAEP-256 row is the control: its RSA1_5 refusal is the layer's, not the client's.
    [Theory]
    [InlineData(FapiClientId, EncryptionAlgorithms.KeyManagement.Rsa1_5, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest, false)]
    [InlineData(FapiClientId, EncryptionAlgorithms.KeyManagement.RsaOaep256, HttpStatusCode.OK, null, true)]
    [InlineData(PlainClientId, EncryptionAlgorithms.KeyManagement.Rsa1_5, HttpStatusCode.OK, null, true)]
    public async Task ARequestObjectLayer_IsJudgedUnderTheAuthenticatedClientsProfile(
        string clientId, string keyManagement, HttpStatusCode expectedStatus, string? expectedError, bool decrypted)
    {
        using var response = await InitiateAsync(clientId, keyManagement, authenticated: true);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(expectedStatus == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
        Assert.Equal(decrypted, _decryptionKeyReads.Count > 0);
    }

    // CIBA Core 1.0 section 13: HTTP 401 before the object is read, so a stranger cannot make the server decrypt one.
    [Fact]
    public async Task AnUnauthenticatedCaller_IsInvalidClient_BeforeItsObjectIsDecrypted()
    {
        using var response = await InitiateAsync(PlainClientId, EncryptionAlgorithms.KeyManagement.Rsa1_5, authenticated: false);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClient, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
        Assert.Equal(0, _decryptionKeyReads.Count);
    }

    // CIBA Core 1.0 section 7.1: a client registered with "none" authenticates nobody, so section 13 answers
    // unauthorized_client.
    [Fact]
    public async Task ACallerNamingAPublicClient_IsUnauthorized_BeforeItsObjectIsDecrypted()
    {
        using var response = await InitiateAsync(
            PublicClientId, EncryptionAlgorithms.KeyManagement.Rsa1_5, authenticated: false, signedBy: PlainClientId);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(HttpStatusCode.BadRequest == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.UnauthorizedClient, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
        Assert.Equal(0, _decryptionKeyReads.Count);
    }

    // CIBA Core 1.0 section 7.1.1: the object's issuer MUST be the client_id of the OAuth Client.
    [Fact]
    public async Task ARequestObjectIssuedByAnotherClient_IsRefused()
    {
        using var response = await InitiateAsync(
            PlainClientId, EncryptionAlgorithms.KeyManagement.RsaOaep256, authenticated: true, signedBy: FapiClientId);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(HttpStatusCode.BadRequest == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // Under FAPI 1.0 Advanced the object is the whole request, so one naming no scope lacks a required parameter
    // (CIBA Core 1.0 section 13).
    [Theory]
    [InlineData(true, HttpStatusCode.OK, null)]
    [InlineData(false, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    public async Task AStrictlyProcessedRequestObject_MustNameItsScope(
        bool namesItsScope, HttpStatusCode expectedStatus, string? expectedError)
    {
        var requestObject = await SignedRequestAsync(FapiClientId, token =>
        {
            if (!namesItsScope)
                token.Payload.Json.Remove(CibaParameters.Scope);
        });

        using var response = await PostAsync(FapiClientId, requestObject);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(expectedStatus == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // CIBA Core 1.0 section 7.1.1 requires aud, iss, exp, iat, nbf and jti in a signed authentication request.
    [Theory]
    [InlineData(null, HttpStatusCode.OK, null)]
    [InlineData(JwtClaimTypes.Issuer, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(JwtClaimTypes.Audience, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(JwtClaimTypes.ExpiresAt, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(JwtClaimTypes.IssuedAt, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(JwtClaimTypes.NotBefore, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(JwtClaimTypes.JwtId, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    public async Task ASignedRequestLackingARegisteredClaim_IsRefused(
        string? omitted, HttpStatusCode expectedStatus, string? expectedError)
    {
        var requestObject = await SignedRequestAsync(PlainClientId, token =>
        {
            if (omitted is null)
                return;

            token.Payload.Json.Remove(omitted);
            // Named by client_id instead, the signer is still not found, since its keys are looked up by iss
            if (omitted == JwtClaimTypes.Issuer)
                token.Payload.Json[IanaClaimTypes.ClientId] = PlainClientId;
        });

        if (omitted is not null)
            Assert.False(PayloadOf(requestObject).ContainsKey(omitted), $"the object still carries {omitted}");

        using var response = await PostAsync(PlainClientId, requestObject);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(expectedStatus == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // A null exp, iat or nbf names no time (a null exp would never expire); a null or empty iss or jti names nothing.
    [Theory]
    [InlineData(JwtClaimTypes.Issuer, null)]
    [InlineData(JwtClaimTypes.Issuer, "")]
    [InlineData(JwtClaimTypes.Audience, null)]
    [InlineData(JwtClaimTypes.ExpiresAt, null)]
    [InlineData(JwtClaimTypes.IssuedAt, null)]
    [InlineData(JwtClaimTypes.NotBefore, null)]
    [InlineData(JwtClaimTypes.JwtId, null)]
    [InlineData(JwtClaimTypes.JwtId, "")]
    public async Task ARegisteredClaimWithoutAValue_IsRefused(string claim, string? value)
    {
        var requestObject = await SignedRequestAsync(PlainClientId, token =>
        {
            token.Payload.Json[claim] = value is null ? null : JsonValue.Create(value);
            // Named by client_id instead, the signer is still not found, since its keys are looked up by iss
            if (claim == JwtClaimTypes.Issuer)
                token.Payload.Json[IanaClaimTypes.ClientId] = PlainClientId;
        });

        Assert.True(PayloadOf(requestObject).ContainsKey(claim), $"the object no longer carries {claim}");

        using var response = await PostAsync(PlainClientId, requestObject);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(HttpStatusCode.BadRequest == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // CIBA Core 1.0 section 7.1.1: the audience MUST contain the Issuer Identifier of the OP.
    [Theory]
    [InlineData(new[] { Host + Acme + AuthorizePath }, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(new[] { "https://elsewhere.example.com", Host + Acme }, HttpStatusCode.OK, null)]
    public async Task TheAudience_MustContainTheIssuer(
        string[] audiences, HttpStatusCode expectedStatus, string? expectedError)
    {
        var requestObject = await SignedRequestAsync(PlainClientId, token => token.Payload.Audiences = audiences);

        using var response = await PostAsync(PlainClientId, requestObject);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(expectedStatus == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // CIBA Core 1.0 section 7.1.1: the object MUST be secured with an asymmetric signature.
    [Theory]
    [InlineData(PlainClientId, SigningAlgorithms.None, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(PlainClientId, SigningAlgorithms.HS256, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(PlainClientId, SigningAlgorithms.RS256, HttpStatusCode.OK, null)]
    [InlineData(PlainClientId, SigningAlgorithms.PS256, HttpStatusCode.OK, null)]
    [InlineData(FapiClientId, SigningAlgorithms.None, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(FapiClientId, SigningAlgorithms.HS256, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(FapiClientId, SigningAlgorithms.PS256, HttpStatusCode.OK, null)]
    public async Task ARequestObject_MustCarryAnAsymmetricSignature(
        string clientId, string algorithm, HttpStatusCode expectedStatus, string? expectedError)
    {
        var token = RequestToken(clientId);
        JsonWebKey? key = algorithm switch
        {
            SigningAlgorithms.None => null,
            SigningAlgorithms.HS256 => SharedKey,
            SigningAlgorithms.RS256 or SigningAlgorithms.PS256 => ClientKey,
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, null),
        };
        token.Header.Algorithm = algorithm;
        token.Header.KeyId = key?.KeyId;
        var requestObject = await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);

        using var response = await PostAsync(clientId, requestObject);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(expectedStatus == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // FAPI-CIBA section 5.2.2 requires Backchannel Authentication requests to be signed (CIBA Core 1.0 section 7.1.1).
    [Theory]
    [InlineData(FapiClientId, HttpStatusCode.BadRequest, ErrorCodes.InvalidRequest)]
    [InlineData(PlainClientId, HttpStatusCode.OK, null)]
    public async Task PlainParameters_AreRefusedForTheClientHeldToFapi(
        string clientId, HttpStatusCode expectedStatus, string? expectedError)
    {
        using var response = await _http!.PostAsync(
            Acme + AuthorizePath,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(clientId),
            }),
            TestContext.Current.CancellationToken);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.True(expectedStatus == response.StatusCode, $"{response.StatusCode}: {body}");
        Assert.Equal(expectedError, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    private async Task<string> SignedRequestAsync(string clientId, Action<JsonWebToken> change)
    {
        var token = RequestToken(clientId);
        change(token);
        return await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, ClientKey);
    }

    private static JsonObject PayloadOf(string jwt)
        => JsonNode.Parse(Base64Url.DecodeFromChars(jwt.Split('.')[1]))!.AsObject();

    private async Task<HttpResponseMessage> PostAsync(string clientId, string requestObject)
        => await _http!.PostAsync(
            Acme + AuthorizePath,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [CibaParameters.Request] = requestObject,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(clientId),
            }),
            TestContext.Current.CancellationToken);

    private async Task<HttpResponseMessage> InitiateAsync(
        string clientId, string keyManagement, bool authenticated, string? signedBy = null)
    {
        var form = new Dictionary<string, string>
        {
            [CibaParameters.Request] = await RequestObjectAsync(signedBy ?? clientId, keyManagement),
        };
        if (authenticated)
        {
            form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
            form[ClientRequest.Parameters.ClientAssertion] = await ClientAssertionAsync(clientId);
        }
        else
        {
            form[ClientRequest.Parameters.ClientId] = clientId;
        }

        return await _http!.PostAsync(
            Acme + AuthorizePath, new FormUrlEncodedContent(form), TestContext.Current.CancellationToken);
    }

    private async Task<string> RequestObjectAsync(string clientId, string keyManagement)
        => await _app!.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            RequestToken(clientId), ClientKey, EncryptionKey.Sanitize(includePrivateKeys: false), keyManagement);

    private static JsonWebToken RequestToken(string clientId)
    {
        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.PS256, KeyId = ClientKey.KeyId },
            Payload =
            {
                Issuer = clientId,
                Audiences = [Host + Acme],
                JwtId = Guid.NewGuid().ToString("N"),
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(5),
            },
        };
        token.Payload.Json[CibaParameters.Scope] = Scopes.OpenId;
        token.Payload.Json[CibaParameters.LoginHint] = LoginHint;
        return token;
    }

    private async Task<string> ClientAssertionAsync(string clientId)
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
                    Audiences = [Host + Acme],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            ClientKey);
    }

    private sealed class DecryptionKeyReads
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Add() => Interlocked.Increment(ref _count);
    }

    // Counts every private key handed out, which opening a JWE layer takes.
    private sealed class CountingDecryptionKeys(IAuthServiceKeysProvider inner, DecryptionKeyReads reads)
        : IAuthServiceKeysProvider
    {
        public async IAsyncEnumerable<JsonWebKey> GetEncryptionKeys(TenantDefinition tenant, bool includePrivateKeys = false)
        {
            await foreach (var key in inner.GetEncryptionKeys(tenant, includePrivateKeys))
            {
                if (includePrivateKeys)
                    reads.Add();
                yield return key;
            }
        }

        public IAsyncEnumerable<JsonWebKey> GetSigningKeys(TenantDefinition tenant, bool includePrivateKeys = false)
            => inner.GetSigningKeys(tenant, includePrivateKeys);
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
