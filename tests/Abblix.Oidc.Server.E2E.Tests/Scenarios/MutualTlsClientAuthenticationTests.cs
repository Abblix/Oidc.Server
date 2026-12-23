// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 8705 client authentication at the token endpoint: section 2.1 validates the certificate chain, section 2.2
/// the key the client registered.
/// </summary>
public class MutualTlsClientAuthenticationTests(TestFactory factory) : TestBase(factory)
{
    private const string PkiClientId = "e2e-tls-client-auth";
    private const string SelfSignedClientId = "e2e-self-signed-tls-client-auth";
    private const string ClientHostName = "client.example.com";
    private const string ConfigurationSection = "Oidc";

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    [Fact]
    public async Task Tls_client_auth_accepts_a_certificate_of_a_listed_authority()
    {
        using var certificate = Authority.Issue("CN=client", WithClientHostName);

        var (status, _) = await RequestTokenAsync(PkiClientId, certificate);

        Assert.Equal(HttpStatusCode.OK, status);
    }

    [Fact]
    public async Task Tls_client_auth_requires_a_chain_to_a_listed_authority()
    {
        using var certificate = TestCertificateAuthority.SelfSigned("CN=client", WithClientHostName);

        var (status, body) = await RequestTokenAsync(PkiClientId, certificate);

        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Equal(ErrorCodes.InvalidClient, body[ResponseParameters.Error]?.GetValue<string>());
    }

    [Fact]
    public async Task Self_signed_tls_client_auth_accepts_the_registered_key_without_a_chain()
    {
        using var certificate = TestCertificateAuthority.SelfSigned("CN=client");

        var (status, _) = await RequestTokenAsync(SelfSignedClientId, certificate);

        Assert.Equal(HttpStatusCode.OK, status);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Discovery_and_registration_offer_tls_client_auth_where_an_authority_is_listed(bool listed)
    {
        using var certificate = TestCertificateAuthority.SelfSigned("CN=client");
        await using var host = HostWithMutualTlsClients(certificate, listed ? [Authority.RootEncoded] : []);
        using var client = host.CreateClient();

        var discovery = await client.GetFromJsonAsync<JsonObject>(
            "/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        var methods = discovery![ConfigurationResponse.Parameters.TokenEndpointAuthMethodsSupported]!.AsArray()
            .Select(method => method!.GetValue<string>())
            .ToArray();

        using var registration = await client.PostAsJsonAsync(
            discovery[ConfigurationResponse.Parameters.RegistrationEndpoint]!.GetValue<string>(),
            new JsonObject
            {
                [ClientRegistrationRequest.Parameters.TokenEndpointAuthMethod] = ClientAuthenticationMethods.TlsClientAuth,
                [ClientRegistrationRequest.Parameters.TlsClientAuthSanDns] = new JsonArray(ClientHostName),
                [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            },
            TestContext.Current.CancellationToken);

        Assert.Equal(listed, methods.Contains(ClientAuthenticationMethods.TlsClientAuth));
        Assert.Contains(ClientAuthenticationMethods.SelfSignedTlsClientAuth, methods);
        Assert.Equal(listed ? HttpStatusCode.Created : HttpStatusCode.BadRequest, registration.StatusCode);

        var body = await registration.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(
            !listed, body.Contains(nameof(OidcOptions.TlsClientAuthCertificateAuthorities), StringComparison.Ordinal));
    }

    private async Task<(HttpStatusCode Status, JsonObject Body)> RequestTokenAsync(
        string clientId, X509Certificate2 certificate)
    {
        await using var host = HostWithMutualTlsClients(certificate, [Authority.RootEncoded]);
        using var client = new HttpClient(
            host.Server.CreateHandler(context => context.Connection.ClientCertificate = certificate));
        client.BaseAddress = TestServerAddress.BaseAddress;

        var discovery = await FetchDiscoveryAsync(client);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = clientId,
        });
        using var response = await client.PostAsync(
            discovery.TokenEndpoint, content, TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response.StatusCode, JsonNode.Parse(body)!.AsObject());
    }

    private WebApplicationFactory<Program> HostWithMutualTlsClients(X509Certificate2 selfSigned, string[] authorities)
        => Factory.WithWebHostBuilder(builder => builder
            .ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(
                authorities.Select((authority, index) => KeyValuePair.Create<string, string?>(
                    $"{ConfigurationSection}:{nameof(OidcOptions.TlsClientAuthCertificateAuthorities)}:{index}",
                    authority))))
            .ConfigureTestServices(services => services
                .AddOptions<OidcOptions>()
                .BindConfiguration(ConfigurationSection)
                .PostConfigure(options => options.Clients =
                [
                    ..options.Clients,
                    new ClientInfo(PkiClientId)
                    {
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
                        TlsClientAuth = new TlsClientAuthOptions { SanDns = [ClientHostName] },
                        AllowedGrantTypes = [GrantTypes.ClientCredentials],
                    },
                    new ClientInfo(SelfSignedClientId)
                    {
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
                        Jwks = new JsonWebKeySet([selfSigned.ToJsonWebKey() with { Usage = PublicKeyUsages.Signature }]),
                        AllowedGrantTypes = [GrantTypes.ClientCredentials],
                    },
                ])));

    private static void WithClientHostName(CertificateRequest request)
    {
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(ClientHostName);
        request.CertificateExtensions.Add(names.Build());
    }
}
