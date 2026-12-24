// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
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
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The token endpoint of a server held to the FAPI 2.0 Security Profile, for clients authenticating with
/// private_key_jwt.
/// </summary>
public class Fapi2TokenEndpointTests(TestFactory factory) : TestBase(factory)
{
    private const string MachineId = "machine";
    private const string CertificateBoundMachineId = "machine-certificate-bound";

    private static readonly RsaJsonWebKey ClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    /// <summary>
    /// FAPI 2.0 Security Profile section 5.3.2.1 has the server "only issue sender-constrained access tokens", so a token
    /// request carrying neither a DPoP proof nor a client certificate is refused. A client registered for
    /// certificate-bound tokens lacks the certificate, as when it calls the token endpoint outside
    /// mtls_endpoint_aliases (RFC 8705 section 5), and is answered invalid_client; any other client lacks the proof.
    /// </summary>
    [Theory]
    [InlineData(CertificateBoundMachineId, ErrorCodes.InvalidClient, HttpStatusCode.Unauthorized)]
    [InlineData(MachineId, ErrorCodes.InvalidDPoPProof, HttpStatusCode.BadRequest)]
    public async Task ATokenRequestWithoutASenderConstraint_IsRefusedForWhatItLacks(
        string clientId, string expectedError, HttpStatusCode expectedStatus)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                options.Clients = [Machine(MachineId), Machine(CertificateBoundMachineId) with
                {
                    TlsClientCertificateBoundAccessTokens = true,
                }];
                options.DefaultSecurityProfile = ClientSecurityProfile.Fapi2;
            })));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
            [ClientRequest.Parameters.ClientAssertion] =
                await ClientAssertionAsync(host, clientId, discovery.Issuer.OriginalString),
        });

        Assert.Equal(expectedStatus, response.StatusCode);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(expectedError, body[ResponseParameters.Error]!.GetValue<string>());
    }

    private static ClientInfo Machine(string clientId) => new(clientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        Jwks = new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)]),
        AllowedGrantTypes = [GrantTypes.ClientCredentials],
        AllowedResponseTypes = [[ResponseTypes.Code]],
    };

    private static async Task<string> ClientAssertionAsync(
        WebApplicationFactory<Program> host, string clientId, string issuer)
    {
        var now = TimeProvider.System.GetUtcNow();
        return await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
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
}
