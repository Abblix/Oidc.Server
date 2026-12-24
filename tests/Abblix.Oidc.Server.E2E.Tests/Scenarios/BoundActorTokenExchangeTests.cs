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
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// The client an actor token was issued to proves the key or the certificate it is bound to, as for a subject token.
// Each row names a key or a certificate by letter, "-" for none: the subject token's, the actor token's and the one the
// exchange request presents. An accepted exchange issues a token bound to what the request presented.
public class BoundActorTokenExchangeTests(TestFactory factory) : DPoPTestBase(factory)
{
    private const string OwnerClientId = "e2e-actor-owner";
    private const string BrokerClientId = "e2e-actor-broker";

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    [Theory]
    [InlineData(OwnerClientId, OwnerClientId, "-", "A", "-", ErrorCodes.InvalidDPoPProof)]
    [InlineData(OwnerClientId, OwnerClientId, "-", "A", "C", ErrorCodes.InvalidDPoPProof)]
    [InlineData(OwnerClientId, OwnerClientId, "-", "A", "A", null)]
    [InlineData(OwnerClientId, OwnerClientId, "A", "A", "A", null)]
    [InlineData(OwnerClientId, OwnerClientId, "S", "-", "S", null)]
    [InlineData(OwnerClientId, OwnerClientId, "S", "A", "S", ErrorCodes.InvalidRequest)]
    [InlineData(OwnerClientId, OwnerClientId, "S", "A", "A", ErrorCodes.InvalidRequest)]
    [InlineData(BrokerClientId, BrokerClientId, "S", "A", "-", ErrorCodes.InvalidDPoPProof)]
    [InlineData(BrokerClientId, BrokerClientId, "S", "A", "S", ErrorCodes.InvalidDPoPProof)]
    [InlineData(BrokerClientId, BrokerClientId, "S", "A", "A", null)]
    [InlineData(BrokerClientId, OwnerClientId, "S", "A", "-", null)]
    [InlineData(BrokerClientId, OwnerClientId, "S", "A", "C", null)]
    public async Task ADPoPBoundActorToken_RequiresItsKey_OfItsOwnClient(
        string requester, string actorOwner, string subjectKey, string actorKey, string presented, string? expectedError)
    {
        using var s = new DPoPProofGenerator();
        using var a = new DPoPProofGenerator();
        using var c = new DPoPProofGenerator();
        var keys = new Dictionary<string, DPoPProofGenerator> { ["S"] = s, ["A"] = a, ["C"] = c };

        await using var host = HostWithClients();
        using var client = ClientOf(host, () => null);

        var body = await ExchangeAsync(
            client, requester, actorOwner, subjectKey, actorKey, presented,
            (key, endpoint) => keys.GetValueOrDefault(key)?.BuildProof(HttpMethods.Post, endpoint));

        AssertOutcome(
            body,
            expectedError,
            IanaClaimTypes.ConfirmationMethods.JwkThumbprint,
            keys.GetValueOrDefault(presented)?.Thumbprint);
    }

    [Theory]
    [InlineData(OwnerClientId, OwnerClientId, "-", "A", "-", ErrorCodes.InvalidGrant)]
    [InlineData(OwnerClientId, OwnerClientId, "-", "A", "C", ErrorCodes.InvalidGrant)]
    [InlineData(OwnerClientId, OwnerClientId, "-", "A", "A", null)]
    [InlineData(OwnerClientId, OwnerClientId, "A", "A", "A", null)]
    [InlineData(OwnerClientId, OwnerClientId, "S", "-", "S", null)]
    [InlineData(OwnerClientId, OwnerClientId, "S", "A", "S", ErrorCodes.InvalidRequest)]
    [InlineData(OwnerClientId, OwnerClientId, "S", "A", "A", ErrorCodes.InvalidRequest)]
    [InlineData(BrokerClientId, BrokerClientId, "S", "A", "-", ErrorCodes.InvalidGrant)]
    [InlineData(BrokerClientId, BrokerClientId, "S", "A", "S", ErrorCodes.InvalidGrant)]
    [InlineData(BrokerClientId, BrokerClientId, "S", "A", "A", null)]
    [InlineData(BrokerClientId, OwnerClientId, "S", "A", "-", null)]
    [InlineData(BrokerClientId, OwnerClientId, "S", "A", "C", null)]
    public async Task ACertificateBoundActorToken_RequiresItsCertificate_OfItsOwnClient(
        string requester, string actorOwner, string subjectKey, string actorKey, string presented, string? expectedError)
    {
        using var s = Authority.Issue("CN=client");
        using var a = Authority.Issue("CN=client");
        using var c = Authority.Issue("CN=client");
        var certificates = new Dictionary<string, X509Certificate2> { ["S"] = s, ["A"] = a, ["C"] = c };
        X509Certificate2? connection = null;

        await using var host = HostWithClients();
        using var client = ClientOf(host, () => connection);

        var body = await ExchangeAsync(
            client, requester, actorOwner, subjectKey, actorKey, presented,
            (certificate, _) =>
            {
                connection = certificates.GetValueOrDefault(certificate);
                return null;
            });

        AssertOutcome(
            body,
            expectedError,
            IanaClaimTypes.ConfirmationMethods.CertificateSha256Thumbprint,
            connection is null ? null : Base64Url.EncodeToString(SHA256.HashData(connection.RawData)));
    }

    // A key binds the subject token (K) and a certificate the actor token (C), so the request presents both
    [Theory]
    [InlineData("K", ErrorCodes.InvalidGrant)]
    [InlineData("C", ErrorCodes.InvalidDPoPProof)]
    [InlineData("KC", null)]
    public async Task ASubjectBoundToAKey_AndAnActorBoundToACertificate_RequireBoth(string presented, string? expectedError)
    {
        using var key = new DPoPProofGenerator();
        using var certificate = Authority.Issue("CN=client");
        X509Certificate2? connection = null;

        await using var host = HostWithClients();
        using var client = ClientOf(host, () => connection);

        var body = await ExchangeAsync(
            client, OwnerClientId, OwnerClientId, "K", "C", presented,
            (means, endpoint) =>
            {
                connection = means.Contains('C') ? certificate : null;
                return means.Contains('K') ? key.BuildProof(HttpMethods.Post, endpoint) : null;
            });

        AssertOutcome(body, expectedError, IanaClaimTypes.ConfirmationMethods.JwkThumbprint, key.Thumbprint);
        AssertOutcome(
            body,
            expectedError,
            IanaClaimTypes.ConfirmationMethods.CertificateSha256Thumbprint,
            Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)));
    }

    /// <summary>
    /// Obtains both tokens and exchanges them. <paramref name="present"/> makes the next request present the key or the
    /// certificate of the given letter, and returns the DPoP proof to send, if any.
    /// </summary>
    private static async Task<JsonObject> ExchangeAsync(
        HttpClient client,
        string requester,
        string actorOwner,
        string subjectKey,
        string actorKey,
        string presented,
        Func<string, Uri, string?> present)
    {
        var discovery = await FetchDiscoveryAsync(client);

        async Task<string> TokenOf(string clientId, string key)
        {
            var proof = present(key, discovery.TokenEndpoint);
            var tokens = await DriveParAuthorizeTokenAsync(client, discovery, clientId, parProof: null, tokenProof: proof);
            return tokens[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>();
        }

        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = await TokenOf(OwnerClientId, subjectKey),
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
            [TokenRequest.Parameters.ActorToken] = await TokenOf(actorOwner, actorKey),
            [TokenRequest.Parameters.ActorTokenType] = TokenExchangeTokenTypes.AccessToken,
            [ClientRequest.Parameters.ClientId] = requester,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, form, present(presented, discovery.TokenEndpoint));
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.BadRequest });
        return body.AsObject();
    }

    private static void AssertOutcome(JsonObject body, string? expectedError, string confirmation, string? expectedThumbprint)
    {
        Assert.Equal(expectedError, body[ResponseParameters.Error]?.GetValue<string>());
        if (expectedError is not null)
        {
            return;
        }

        var claims = DecodeJwtPayload(body[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>());
        Assert.NotNull(claims[IanaClaimTypes.Act]);
        Assert.Equal(expectedThumbprint, claims[IanaClaimTypes.Cnf]?[confirmation]?.GetValue<string>());
    }

    private WebApplicationFactory<Program> HostWithClients()
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                var owner = options.Clients.Single(c => c.ClientId == TestConstants.DPoPOpportunisticClientId) with
                {
                    ClientId = OwnerClientId,
                    TlsClientCertificateBoundAccessTokens = true,
                };
                options.Clients =
                [
                    .. options.Clients,
                    owner,
                    owner with
                    {
                        ClientId = BrokerClientId,
                        AllowCrossClientSubjectTokenExchange = true,
                    },
                ];
            })));

    private static HttpClient ClientOf(WebApplicationFactory<Program> host, Func<X509Certificate2?> certificate)
        => new(host.Server.CreateHandler(context => context.Connection.ClientCertificate = certificate()))
        {
            BaseAddress = TestServerAddress.BaseAddress,
        };
}
