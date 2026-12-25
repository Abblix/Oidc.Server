// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// Each client names its own profile: one server serves every family.
public sealed record FapiPlanFamily(
    ClientSecurityProfile Profile,
    string Scope,
    SuitePlan[] Plans)
{
    private const string SuiteScope = "openid profile offline_access";

    public static FapiPlanFamily Fapi2SecurityProfile { get; } = new(
        ClientSecurityProfile.Fapi2,
        SuiteScope,
        [
            new SuitePlan("abblix-fapi2-pkjwt-dpop", AuthenticatesByMutualTls: false, BindsTokensByMutualTls: false),
            new SuitePlan("abblix-fapi2-pkjwt-mtls", AuthenticatesByMutualTls: false, BindsTokensByMutualTls: true),
            new SuitePlan("abblix-fapi2-mtls-dpop", AuthenticatesByMutualTls: true, BindsTokensByMutualTls: false),
            new SuitePlan("abblix-fapi2-mtls-mtls", AuthenticatesByMutualTls: true, BindsTokensByMutualTls: true),
        ]);

    public static FapiPlanFamily[] All { get; } = [Fapi2SecurityProfile];

    public (IReadOnlyList<ClientInfo> Clients, IReadOnlyDictionary<string, JsonObject> PlanConfigurations) Declare(
        Uri issuer, Uri mtlsBase, Uri suite)
    {
        var clients = new List<ClientInfo>();
        var configurations = new Dictionary<string, JsonObject>();

        foreach (var plan in Plans)
        {
            var pair = new[] { 1, 2 }
                .Select(number => $"{plan.Alias}-{number}")
                .Select(clientId => (
                    Client: ClientOf(clientId, plan, suite),
                    Credentials: ClientCredentials.Create(clientId, SigningAlgorithms.PS256)))
                .ToArray();

            foreach (var (client, credentials) in pair)
            {
                client.Jwks = new JsonWebKeySet([credentials.PublicKey]);
                clients.Add(client);
            }

            configurations[plan.Alias] = SuiteConfiguration(plan, issuer, mtlsBase, pair);
        }

        return (clients, configurations);
    }

    private ClientInfo ClientOf(string clientId, SuitePlan plan, Uri suite)
    {
        var callback = SuiteAddress(suite, plan, "callback");
        return new ClientInfo(clientId)
        {
            SecurityProfile = Profile,
            TokenEndpointAuthMethod = plan.AuthenticatesByMutualTls
                ? ClientAuthenticationMethods.SelfSignedTlsClientAuth
                : ClientAuthenticationMethods.PrivateKeyJwt,
            TokenEndpointAuthSigningAlgorithm = plan.AuthenticatesByMutualTls ? null : SigningAlgorithms.PS256,
            TlsClientCertificateBoundAccessTokens = plan.BindsTokensByMutualTls,
            RequireDPoP = !plan.BindsTokensByMutualTls,

            // Each one stated, since the defaults are RS256, which no FAPI profile admits
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,

            // The suite's second client sends its redirect URI with a query the client is told to register
            RedirectUris = [callback, new Uri(callback + "?dummy1=lorem&dummy2=ipsum")],
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            AllowedResponseTypes = [[ResponseTypes.Code]],
            OfflineAccessAllowed = true,
        };
    }

    private static Uri SuiteAddress(Uri suite, SuitePlan plan, string endpoint)
        => new(suite, $"/test/a/{plan.Alias}/{endpoint}");

    private JsonObject SuiteConfiguration(
        SuitePlan plan,
        Uri issuer,
        Uri mtlsBase,
        (ClientInfo Client, ClientCredentials Credentials)[] pair)
    {
        // The suite calls the resource with the access token: on the mutual-TLS alias when the token is bound to the
        // client certificate, which reaches the server only there
        var resourceBase = plan.BindsTokensByMutualTls ? mtlsBase : issuer;
        return new JsonObject
        {
            ["alias"] = plan.Alias,
            ["description"] = $"Abblix OIDC Server conformance host, {plan.Alias}",
            ["server"] = new JsonObject { ["discoveryUrl"] = new Uri(issuer, ".well-known/openid-configuration").AbsoluteUri },
            ["client"] = SuiteClient(plan, pair[0]),
            ["client2"] = SuiteClient(plan, pair[1]),
            ["mtls"] = SuiteCertificate(pair[0].Credentials),
            ["mtls2"] = SuiteCertificate(pair[1].Credentials),
            ["resource"] = new JsonObject { ["resourceUrl"] = new Uri(resourceBase, "connect/userinfo").AbsoluteUri },
        };
    }

    private JsonObject SuiteClient(SuitePlan plan, (ClientInfo Client, ClientCredentials Credentials) member)
    {
        var client = new JsonObject
        {
            ["client_id"] = member.Client.ClientId,
            ["scope"] = Scope,
            ["jwks"] = JsonSerializer.SerializeToNode(new JsonWebKeySet([member.Credentials.PrivateKey])),
        };

        if (!plan.BindsTokensByMutualTls)
            client["dpop_signing_alg"] = SigningAlgorithms.PS256;

        return client;
    }

    private static JsonObject SuiteCertificate(ClientCredentials credentials) => new()
    {
        ["key"] = credentials.PrivateKeyPem,
        ["cert"] = credentials.CertificatePem,
        ["ca"] = credentials.CertificatePem,
    };
}
