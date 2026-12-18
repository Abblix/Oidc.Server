// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// RFC 9701 section 6: introspection_signed_response_alg defaults to RS256, and no key for it is answered 406.
public sealed class IntrospectionDefaultAlgorithmTests
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string ClientId = "resource-server";
    private const string ClientSecret = "resource-server-secret";
    private const string Jwt = MediaTypes.TokenIntrospectionJwt;
    private const string Json = System.Net.Mime.MediaTypeNames.Application.Json;

    private static async Task<WebApplication> StartAsync(
        JsonWebKey signingKey,
        string serviceTokenAlgorithm,
        JsonWebKeySet? clientKeys = null,
        string introspectionAlgorithm = SigningAlgorithms.None,
        string? keyManagementAlgorithm = null,
        string? contentEncryptionAlgorithm = null,
        LevelRecordingLoggerProvider? logs = null)
    {
        await TestLicense.Loaded;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        if (logs is not null)
            builder.Services.AddSingleton<ILoggerProvider>(logs);
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddIntrospection();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.Introspection;
            options.ServiceTokens.AccessToken.Signing.Algorithm = serviceTokenAlgorithm;
            options.ServiceTokens.RefreshToken.Signing.Algorithm = serviceTokenAlgorithm;
            options.ServiceTokens.RegistrationAccessToken.Signing.Algorithm = serviceTokenAlgorithm;
            options.ServiceTokens.InitialAccessToken.Signing.Algorithm = serviceTokenAlgorithm;
        });
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri(Host + Acme),
            SigningKeys = [signingKey],
            Clients =
            [
                new ClientInfo(ClientId)
                {
                    ClientSecrets =
                    [
                        new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)) },
                    ],
                    TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                    AllowedGrantTypes = [GrantTypes.ClientCredentials],
                    IdentityTokenSignedResponseAlgorithm = serviceTokenAlgorithm,
                    IntrospectionSignedResponseAlgorithm = introspectionAlgorithm,
                    IntrospectionEncryptedResponseAlgorithm = keyManagementAlgorithm,
                    IntrospectionEncryptedResponseEncryption = contentEncryptionAlgorithm,
                    Jwks = clientKeys,
                },
            ],
        }));

        var app = builder.Build();
        app.UseMultiTenancy();
        app.UseCors();
        app.MapOidcEndpoints();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static async Task<HttpResponseMessage> IntrospectAsync(
        WebApplication app,
        string accept = MediaTypes.TokenIntrospectionJwt)
    {
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(Host);

        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + "/connect/introspect")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [IntrospectionRequest.Parameters.Token] = "any-token",
                [ClientRequest.Parameters.ClientId] = ClientId,
                [ClientRequest.Parameters.ClientSecret] = ClientSecret,
            }),
        };
        foreach (var mediaType in accept.Split(','))
            request.Headers.Accept.Add(MediaTypeWithQualityHeaderValue.Parse(mediaType.Trim()));

        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task ATenantWithAnRsaKey_SignsRs256()
    {
        await using var app = await StartAsync(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), SigningAlgorithms.RS256);

        var response = await IntrospectAsync(app);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var jwt = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(jwt.Split('.')[0])))!;
        Assert.Equal(SigningAlgorithms.RS256, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
    }

    // RFC 9701 section 6: no encryption by default, even for a client publishing a key that names no use.
    [Fact]
    public async Task AClientPublishingAKey_WithoutRegisteredEncryption_GetsASignedJwt()
    {
        var clientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        clientKey.Usage = null;
        clientKey.Algorithm = null;
        await using var app = await StartAsync(
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
            SigningAlgorithms.RS256,
            new JsonWebKeySet([clientKey.Sanitize(includePrivateKeys: false)]));

        var response = await IntrospectAsync(app);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var jwt = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(3, jwt.Split('.').Length);
    }

    [Fact]
    public async Task AClientRegisteringEncryption_GetsAJweWithTheRegisteredAlgorithms()
    {
        var clientKey = JsonWebKeyFactory.CreateRsa(
            PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await using var app = await StartAsync(
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
            SigningAlgorithms.RS256,
            new JsonWebKeySet([clientKey.Sanitize(includePrivateKeys: false)]),
            keyManagementAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256,
            contentEncryptionAlgorithm: EncryptionAlgorithms.ContentEncryption.Aes256Gcm);

        var response = await IntrospectAsync(app);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var jwe = (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).Split('.');
        Assert.Equal(5, jwe.Length);
        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(jwe[0])))!;
        Assert.Equal(
            EncryptionAlgorithms.KeyManagement.RsaOaep256, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
        Assert.Equal(
            EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            header[JwtClaimTypes.EncryptionAlgorithm]!.GetValue<string>());
    }

    // RFC 9110 content negotiation: JSON is served where the caller accepts it; 406 is for a caller accepting JWT alone.
    [Fact]
    public async Task ATenantWithoutAKeyForRs256_ServesJsonWhereTheCallerAcceptsIt()
    {
        await using var app = await StartAsync(
            JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256),
            SigningAlgorithms.ES256);

        var response = await IntrospectAsync(
            app, $"{MediaTypes.TokenIntrospectionJwt}, {System.Net.Mime.MediaTypeNames.Application.Json}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(System.Net.Mime.MediaTypeNames.Application.Json, response.Content.Headers.ContentType?.MediaType);
    }

    // RFC 9110 section 12.4.2: the higher weight wins, and the JWT wins a tie.
    [Theory]
    [InlineData(Json + ";q=1, " + Jwt + ";q=0.1", Json)]
    [InlineData(Jwt + ";q=1, " + Json + ";q=0.5", Jwt)]
    [InlineData(Jwt + ";q=0.5, " + Json + ";q=0.5", Jwt)]
    public async Task TheRepresentation_IsTheOneTheCallerWeightsHigher(string accept, string expected)
    {
        await using var app = await StartAsync(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), SigningAlgorithms.RS256);

        var response = await IntrospectAsync(app, accept);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(expected, response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task ARegisteredAlgorithmNoKeyProduces_AnswersNotAcceptable()
    {
        await using var app = await StartAsync(
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
            SigningAlgorithms.RS256,
            introspectionAlgorithm: SigningAlgorithms.ES256);

        var response = await IntrospectAsync(app);

        Assert.Equal(HttpStatusCode.NotAcceptable, response.StatusCode);
    }

    [Fact]
    public async Task ATenantWithoutAKeyForRs256_AnswersNotAcceptable()
    {
        await using var app = await StartAsync(
            JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256),
            SigningAlgorithms.ES256);

        var response = await IntrospectAsync(app);

        Assert.Equal(HttpStatusCode.NotAcceptable, response.StatusCode);
    }

    // The server's own misconfiguration, so it is logged as an error although the caller is only answered 406.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ATenantWithoutTheSigningKey_IsLoggedAsAnError(bool rsaTenant)
    {
        var logs = new LevelRecordingLoggerProvider();
        await using var app = rsaTenant
            ? await StartAsync(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
                SigningAlgorithms.RS256,
                introspectionAlgorithm: SigningAlgorithms.ES256,
                logs: logs)
            : await StartAsync(
                JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256),
                SigningAlgorithms.ES256,
                logs: logs);

        var response = await IntrospectAsync(app);

        Assert.Equal(HttpStatusCode.NotAcceptable, response.StatusCode);
        var entry = Assert.Single(logs.Entries, entry => entry.Category == typeof(ClientJwtFormatter).FullName);
        Assert.Equal(LogLevel.Error, entry.Level);
    }
}
