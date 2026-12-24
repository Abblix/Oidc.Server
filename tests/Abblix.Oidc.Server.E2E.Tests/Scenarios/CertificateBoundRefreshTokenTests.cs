// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 8705 section 4: a public client's refresh token is bound to the certificate its access token is bound to. A client
// that authenticates is bound by its authentication instead (section 7.1). A certificate is named by letter, "-" for none.
public class CertificateBoundRefreshTokenTests(TestFactory factory) : DPoPTestBase(factory)
{
    private const string PublicClientId = "e2e-certificate-public";
    private const string MutualTlsClientId = "e2e-certificate-mutual-tls";
    private const string SecretClientId = "e2e-certificate-secret";
    private const string SubjectDn = "CN=client";

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    private ClientInfo? _publicClient;

    [Theory]
    [InlineData(PublicClientId, "A", "-", ErrorCodes.InvalidGrant)]
    [InlineData(PublicClientId, "A", "B", ErrorCodes.InvalidGrant)]
    [InlineData(PublicClientId, "A", "A", null)]
    [InlineData(PublicClientId, "-", "-", null)]
    [InlineData(PublicClientId, "-", "B", null)]
    [InlineData(MutualTlsClientId, "A", "B", null)]
    [InlineData(SecretClientId, "A", "-", null)]
    public async Task ARefresh_RequiresTheCertificateOfAPublicClientsSession(
        string clientId, string issuedOver, string refreshedOver, string? expectedError)
    {
        using var session = new Session(HostWithClients(), clientId);
        var issued = await session.ObtainAsync(issuedOver);
        Assert.Equal(session.ThumbprintOf(issuedOver), BoundTo(issued));

        var refreshed = await session.RefreshAsync(issued, refreshedOver);

        Assert.Equal(expectedError, refreshed[ErrorResponse.Parameters.Error]?.GetValue<string>());
        if (expectedError is null)
        {
            Assert.Equal(session.ThumbprintOf(refreshedOver), BoundTo(refreshed));
        }
    }

    [Theory]
    [InlineData("A")]
    [InlineData("-")]
    public async Task ARenewedRefreshToken_IsBoundToTheCertificateItWasRenewedOver(string issuedOver)
    {
        using var session = new Session(HostWithClients(), PublicClientId);
        var issued = await session.ObtainAsync(issuedOver);
        var renewed = await session.RefreshAsync(issued, "A");

        var withoutTheCertificate = await session.RefreshAsync(renewed, "-");
        Assert.Equal(ErrorCodes.InvalidGrant, withoutTheCertificate[ErrorResponse.Parameters.Error]?.GetValue<string>());

        // The refused request has not spent the token
        Assert.Equal(session.ThumbprintOf("A"), BoundTo(await session.RefreshAsync(renewed, "A")));
    }

    // RFC 7592 and a host's own store both change a client's authentication method while its sessions live
    [Fact]
    public async Task AClientMovedToMutualTls_IsBoundToTheCertificateItAuthenticatesWith()
    {
        using var session = new Session(HostWithClients(), PublicClientId);
        var issued = await session.ObtainAsync("A");

        _publicClient!.TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth;
        _publicClient.TlsClientAuth = new TlsClientAuthOptions { SubjectDn = SubjectDn };
        var refreshed = await session.RefreshAsync(issued, "B");

        Assert.Equal(session.ThumbprintOf("B"), BoundTo(refreshed));
        Assert.Equal(session.ThumbprintOf("A"), BoundTo(await session.RefreshAsync(refreshed, "A")));
    }

    private static string? BoundTo(JsonObject response)
        => DecodeJwtPayload(response[TokenResponse.Parameters.AccessToken]!.GetValue<string>())[IanaClaimTypes.Cnf]
            ?[IanaClaimTypes.ConfirmationMethods.CertificateSha256Thumbprint]?.GetValue<string>();

    private WebApplicationFactory<Program> HostWithClients()
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<TestTenantSettings>(tenant =>
            {
                tenant.TlsClientAuthCertificateAuthorities = [Authority.RootEncoded];

                var secretClient = tenant.Clients.Single(c => c.ClientId == TestConstants.DPoPOpportunisticClientId) with
                {
                    ClientId = SecretClientId,
                    TlsClientCertificateBoundAccessTokens = true,
                };
                _publicClient = secretClient with
                {
                    ClientId = PublicClientId,
                    ClientSecrets = [],
                    TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
                };
                tenant.Clients =
                [
                    .. tenant.Clients,
                    secretClient,
                    _publicClient,
                    secretClient with
                    {
                        ClientId = MutualTlsClientId,
                        ClientSecrets = [],
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
                        TlsClientAuth = new TlsClientAuthOptions { SubjectDn = SubjectDn },
                    },
                ];
            })));

    /// <summary>
    /// A client's requests to its own host, each over the certificate it names.
    /// </summary>
    private sealed class Session : IDisposable
    {
        private readonly WebApplicationFactory<Program> _host;
        private readonly HttpClient _client;
        private readonly string _clientId;
        private readonly string? _secret;
        private readonly Dictionary<string, X509Certificate2> _certificates = new()
        {
            ["A"] = Authority.Issue(SubjectDn),
            ["B"] = Authority.Issue(SubjectDn),
        };
        private X509Certificate2? _presented;

        public Session(WebApplicationFactory<Program> host, string clientId)
        {
            _host = host;
            _clientId = clientId;
            _secret = clientId == SecretClientId ? TestConstants.ConfidentialClientSecret : null;
            _client = new HttpClient(host.Server.CreateHandler(context => context.Connection.ClientCertificate = _presented))
            {
                BaseAddress = TestServerAddress.BaseAddress,
            };
        }

        public string? ThumbprintOf(string certificate)
            => _certificates.GetValueOrDefault(certificate) is { } presented
                ? Base64Url.EncodeToString(SHA256.HashData(presented.RawData))
                : null;

        public async Task<JsonObject> ObtainAsync(string certificate)
        {
            _presented = _certificates.GetValueOrDefault(certificate);
            return await DriveParAuthorizeTokenAsync(
                _client,
                await FetchDiscoveryAsync(_client),
                _clientId,
                parProof: null,
                tokenProof: null,
                scope: $"{Scopes.OpenId} {Scopes.OfflineAccess}",
                clientSecret: _secret);
        }

        public async Task<JsonObject> RefreshAsync(JsonObject issued, string certificate)
        {
            _presented = _certificates.GetValueOrDefault(certificate);
            var form = new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
                [TokenRequest.Parameters.RefreshToken] =
                    issued[TokenResponse.Parameters.RefreshToken]!.GetValue<string>(),
                [ClientRequest.Parameters.ClientId] = _clientId,
            };
            if (_secret is not null)
            {
                form[ClientRequest.Parameters.ClientSecret] = _secret;
            }

            var discovery = await FetchDiscoveryAsync(_client);
            using var response = await FormPostHelpers.PostFormAsync(_client, discovery.TokenEndpoint, form);
            Assert.Contains(response.StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.BadRequest });
            var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            return JsonNode.Parse(body)!.AsObject();
        }

        public void Dispose()
        {
            _client.Dispose();
            _host.Dispose();
            foreach (var certificate in _certificates.Values)
            {
                certificate.Dispose();
            }
        }
    }
}
