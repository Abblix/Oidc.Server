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
using Abblix.Oidc.Server.Common.Configuration;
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
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A certificate-bound token (RFC 8705) is exchanged by the client it was issued to over the certificate it is bound to.
/// </summary>
public class CertificateBoundTokenExchangeTests(TestFactory factory) : TestBase(factory)
{
    private const string SecretClientId = "e2e-certificate-bound";
    private const string MutualTlsClientId = "e2e-certificate-bound-mtls";
    private const string BrokerClientId = "e2e-certificate-broker";
    private const string ClientHostName = "client.example.com";

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    public enum Presented { None, Another, Same }

    [Theory]
    [InlineData(SecretClientId, SecretClientId, Presented.None, false)]
    [InlineData(SecretClientId, SecretClientId, Presented.Another, false)]
    [InlineData(SecretClientId, SecretClientId, Presented.Same, true)]
    [InlineData(MutualTlsClientId, MutualTlsClientId, Presented.Another, false)]
    [InlineData(MutualTlsClientId, MutualTlsClientId, Presented.Same, true)]
    [InlineData(SecretClientId, BrokerClientId, Presented.None, true)]
    public async Task ABoundToken_IsExchangedByItsClientOverItsOwnCertificate(
        string owner, string requester, Presented presented, bool exchanged)
    {
        using var bound = Authority.Issue("CN=client", WithClientHostName);
        using var another = Authority.Issue("CN=client", WithClientHostName);
        var connection = bound;
        await using var host = HostWithClients();
        using var client = new HttpClient(
            host.Server.CreateHandler(context => context.Connection.ClientCertificate = connection));
        client.BaseAddress = TestServerAddress.BaseAddress;
        var discovery = await FetchDiscoveryAsync(client);

        var (_, issued) = await RequestAsync(client, discovery.TokenEndpoint, owner, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
        });
        var subjectToken = issued[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>();
        Assert.Equal(ThumbprintOf(bound), BoundTo(subjectToken));

        connection = presented switch
        {
            Presented.Same => bound,
            Presented.Another => another,
            _ => null,
        };
        var (status, body) = await RequestAsync(client, discovery.TokenEndpoint, requester, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
        });

        if (!exchanged)
        {
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal(ErrorCodes.InvalidGrant, body[ResponseParameters.Error]!.GetValue<string>());
            return;
        }

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(
            connection is null ? null : ThumbprintOf(connection),
            BoundTo(body[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>()));
    }

    private static async Task<(HttpStatusCode Status, JsonObject Body)> RequestAsync(
        HttpClient client, Uri tokenEndpoint, string clientId, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientId] = clientId;
        if (clientId != MutualTlsClientId)
        {
            form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        }

        using var response = await FormPostHelpers.PostFormAsync(client, tokenEndpoint, form);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response.StatusCode, JsonNode.Parse(body)!.AsObject());
    }

    private static string? BoundTo(string accessToken)
        => DecodeJwtPayload(accessToken)[IanaClaimTypes.Cnf]
            ?[IanaClaimTypes.ConfirmationMethods.CertificateSha256Thumbprint]?.GetValue<string>();

    private static string ThumbprintOf(X509Certificate2 certificate)
        => Base64Url.EncodeToString(SHA256.HashData(certificate.RawData));

    private WebApplicationFactory<Program> HostWithClients()
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                options.TlsClientAuthCertificateAuthorities = [Authority.RootEncoded];

                var secrets = options.Clients.Single(c => c.ClientId == TestConstants.ConfidentialClientId).ClientSecrets;
                options.Clients =
                [
                    ..options.Clients,
                    new ClientInfo(SecretClientId)
                    {
                        ClientSecrets = secrets,
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                        TlsClientCertificateBoundAccessTokens = true,
                        AllowedGrantTypes = [GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                    },
                    new ClientInfo(MutualTlsClientId)
                    {
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
                        TlsClientAuth = new TlsClientAuthOptions { SanDns = [ClientHostName] },
                        AllowedGrantTypes = [GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                    },
                    new ClientInfo(BrokerClientId)
                    {
                        ClientSecrets = secrets,
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                        AllowCrossClientSubjectTokenExchange = true,
                        AllowedGrantTypes = [GrantTypes.TokenExchange],
                    },
                ];
            })));

    private static void WithClientHostName(CertificateRequest request)
    {
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(ClientHostName);
        request.CertificateExtensions.Add(names.Build());
    }
}
