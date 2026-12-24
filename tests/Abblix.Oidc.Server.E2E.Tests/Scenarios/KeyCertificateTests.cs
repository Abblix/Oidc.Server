// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 7517 section 4.7: each string of x5c is a base64-encoded, not base64url-encoded, DER certificate
public class KeyCertificateTests(TestFactory factory) : TestBase(factory)
{
    private const string CertificateChain = "x5c";

    private static X509Certificate2 CreateCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=keys.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Fact]
    public async Task The_certificate_of_a_signing_key_is_published_in_base64()
    {
        using var certificate = CreateCertificate();
        var key = certificate.ToJsonWebKey(includePrivateKeys: true);
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options => options.SigningKeys = [key])));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var keys = await client.GetFromJsonAsync<JsonObject>(discovery.JwksUri, TestContext.Current.CancellationToken);

        var published = Assert.Single(keys!["keys"]!.AsArray())![CertificateChain]!.AsArray();
        Assert.Equal(Convert.ToBase64String(certificate.RawData), Assert.Single(published)!.GetValue<string>());
    }

    // The base64url form is what this server published before, so keys kept in it are still read
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_client_registers_a_key_with_its_certificate(bool base64Url)
    {
        using var certificate = CreateCertificate();

        using var response = await RegisterKeyAsync(certificate, base64Url
            ? Base64Url.EncodeToString(certificate.RawData)
            : Convert.ToBase64String(certificate.RawData));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var registered = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
        var stored = await Factory.Services.GetRequiredService<IClientInfoProvider>()
            .TryFindClientAsync(registered![ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>());
        Assert.Equal(certificate.RawData, Assert.Single(Assert.Single(stored!.Jwks!.Keys).Certificates!));
    }

    [Fact]
    public async Task A_key_whose_certificate_is_in_neither_encoding_is_refused()
    {
        using var certificate = CreateCertificate();

        using var response = await RegisterKeyAsync(certificate, "not a certificate");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private async Task<HttpResponseMessage> RegisterKeyAsync(X509Certificate2 certificate, string chainElement)
    {
        var key = JsonSerializer.SerializeToNode(certificate.ToJsonWebKey())!;
        key[CertificateChain] = new JsonArray(chainElement);
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        return await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint,
            new JsonObject
            {
                [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray("https://client.example.com/callback"),
                [ClientRegistrationRequest.Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
                [ClientRegistrationRequest.Parameters.Jwks] = new JsonObject { ["keys"] = new JsonArray(key) },
            },
            TestContext.Current.CancellationToken);
    }
}
