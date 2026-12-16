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

// Each client names its own profile: one tenant serves every family, since a server without a license serves a
// single issuer.
public sealed record FapiPlanFamily(
    ClientSecurityProfile Profile,
    string Scope,
    SuitePlan[] Plans,
    Action<ClientInfo, SuitePlan, Uri> Configure)
{
    private const string SuiteScope = "openid profile offline_access";

    // Under FAPI 2.0 the suite writes the issuer as the client assertion audience, all that section 5.3.2.1
    // lets the server accept, so the clients keep the default.
    public static FapiPlanFamily Fapi2SecurityProfile { get; } = new(
        ClientSecurityProfile.Fapi2,
        SuiteScope,
        EveryClientAuthenticationAndBinding("abblix-fapi2"),
        (client, _, _) => client.AllowedResponseTypes = [[ResponseTypes.Code]]);

    public static FapiPlanFamily Fapi2MessageSigning { get; } = new(
        ClientSecurityProfile.Fapi2MessageSigning,
        SuiteScope,
        EveryClientAuthenticationAndBinding("abblix-fapi2-ms"),
        (client, _, _) =>
        {
            client.AllowedResponseTypes = [[ResponseTypes.Code]];
            client.RequestObjectSigningAlgorithm = SigningAlgorithms.PS256;
        });

    // The plan names the token or PAR endpoint, or an array, as assertion audience (RFC 9126 section 2, RFC 7523
    // section 3), which RFC 10070 sections 4 and 5 refuse by default, so the clients are granted what they send.
    public static FapiPlanFamily Fapi1Advanced { get; } = new(
        ClientSecurityProfile.Fapi1Advanced,
        SuiteScope,
        [
            new SuitePlan("abblix-fapi1-pkjwt", AuthenticatesByMutualTls: false, BindsTokensByMutualTls: true),
            new SuitePlan("abblix-fapi1-mtls", AuthenticatesByMutualTls: true, BindsTokensByMutualTls: true),
        ],
        (client, plan, _) =>
        {
            // code id_token for the plain response variant, code alone with the jwt response mode for the JARM one
            client.AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken], [ResponseTypes.Code]];
            client.RequestObjectSigningAlgorithm = SigningAlgorithms.PS256;
            client.ClientAssertionAudiences = ClientAssertionAudiences.Issuer |
                                              ClientAssertionAudiences.TokenEndpoint |
                                              ClientAssertionAudiences.PushedAuthorizationRequestEndpoint;
            if (!plan.AuthenticatesByMutualTls)
                client.ClientAssertionAudiences |= ClientAssertionAudiences.AllowArray;

            // Part 2 section 5.2.2 asks PKCE only of a pushed request, which the profile enforces by itself
            client.PkceRequired = false;
        });

    // CIBA Core 1.0 section 7.1 has the server accept the issuer, token or backchannel endpoint URL as audience,
    // while RFC 10070 section 4 refuses the endpoints for every other client, so these are granted them.
    public static FapiPlanFamily Ciba { get; } = new(
        ClientSecurityProfile.Fapi1Advanced,
        SuiteScope,
        [
            new SuitePlan("abblix-ciba-pkjwt-poll", false, true, BackchannelTokenDeliveryModes.Poll),
            new SuitePlan("abblix-ciba-pkjwt-ping", false, true, BackchannelTokenDeliveryModes.Ping),
            new SuitePlan("abblix-ciba-mtls-poll", true, true, BackchannelTokenDeliveryModes.Poll),
            new SuitePlan("abblix-ciba-mtls-ping", true, true, BackchannelTokenDeliveryModes.Ping),
        ],
        (client, plan, suite) =>
        {
            client.AllowedResponseTypes = [];
            client.RedirectUris = [];
            client.AllowedGrantTypes = [GrantTypes.Ciba, GrantTypes.RefreshToken];
            client.BackChannelTokenDeliveryMode = plan.CibaDeliveryMode;
            if (plan.CibaDeliveryMode == BackchannelTokenDeliveryModes.Ping)
                client.BackChannelClientNotificationEndpoint = SuiteAddress(suite, plan, "ciba-notification-endpoint");
            client.BackChannelAuthenticationRequestSigningAlg = SigningAlgorithms.PS256;
            client.ClientAssertionAudiences = ClientAssertionAudiences.Issuer |
                                              ClientAssertionAudiences.TokenEndpoint |
                                              ClientAssertionAudiences.BackChannelAuthenticationEndpoint;
            client.PkceRequired = false;
        });

    public static FapiPlanFamily[] All { get; } = [Fapi2SecurityProfile, Fapi2MessageSigning, Fapi1Advanced, Ciba];

    // Stands in for the end user's device: the suite calls it with its answer (automated_ciba_approval_url).
    public const string CibaApprovalPath = "/conformance/ciba-approval";

    public (IReadOnlyList<ClientInfo> Clients, IReadOnlyDictionary<string, JsonObject> PlanConfigurations) Declare(
        Uri issuer, Uri mtlsBase, Uri suite, string loginHint)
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

            configurations[plan.Alias] = SuiteConfiguration(plan, issuer, mtlsBase, loginHint, pair);
        }

        return (clients, configurations);
    }

    private ClientInfo ClientOf(string clientId, SuitePlan plan, Uri suite)
    {
        var callback = SuiteAddress(suite, plan, "callback");
        var client = new ClientInfo(clientId)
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
            OfflineAccess = OfflineAccess.Allowed,
        };
        Configure(client, plan, suite);
        return client;
    }

    private static Uri SuiteAddress(Uri suite, SuitePlan plan, string endpoint)
        => new(suite, $"/test/a/{plan.Alias}/{endpoint}");

    private JsonObject SuiteConfiguration(
        SuitePlan plan,
        Uri issuer,
        Uri mtlsBase,
        string loginHint,
        (ClientInfo Client, ClientCredentials Credentials)[] pair)
    {
        // The suite calls the resource with the access token: on the mutual-TLS alias when the token is bound to the
        // client certificate, which reaches the server only there
        var resourceBase = plan.BindsTokensByMutualTls ? mtlsBase : issuer;
        var configuration = new JsonObject
        {
            ["alias"] = plan.Alias,
            ["description"] = $"Abblix OIDC Server conformance host, {plan.Alias}",
            ["server"] = new JsonObject { ["discoveryUrl"] = new Uri(issuer, ".well-known/openid-configuration").AbsoluteUri },
            ["client"] = SuiteClient(plan, pair[0], loginHint),
            ["client2"] = SuiteClient(plan, pair[1], loginHint),
            ["mtls"] = SuiteCertificate(pair[0].Credentials),
            ["mtls2"] = SuiteCertificate(pair[1].Credentials),
            ["resource"] = new JsonObject { ["resourceUrl"] = new Uri(resourceBase, "connect/userinfo").AbsoluteUri },
        };

        if (plan.CibaDeliveryMode != null)
        {
            configuration["automated_ciba_approval_url"] =
                new Uri(issuer, CibaApprovalPath).AbsoluteUri + "?auth_req_id={auth_req_id}&action={action}";
        }

        return configuration;
    }

    private JsonObject SuiteClient(SuitePlan plan, (ClientInfo Client, ClientCredentials Credentials) member, string loginHint)
    {
        var client = new JsonObject
        {
            ["client_id"] = member.Client.ClientId,
            ["scope"] = Scope,
            ["jwks"] = JsonSerializer.SerializeToNode(new JsonWebKeySet([member.Credentials.PrivateKey])),
        };

        if (!plan.BindsTokensByMutualTls)
            client["dpop_signing_alg"] = SigningAlgorithms.PS256;

        if (plan.CibaDeliveryMode != null)
        {
            client["hint_type"] = "login_hint";
            client["hint_value"] = loginHint;
        }

        return client;
    }

    private static JsonObject SuiteCertificate(ClientCredentials credentials) => new()
    {
        ["key"] = credentials.PrivateKeyPem,
        ["cert"] = credentials.CertificatePem,
        ["ca"] = credentials.CertificatePem,
    };

    private static SuitePlan[] EveryClientAuthenticationAndBinding(string prefix) =>
    [
        new($"{prefix}-pkjwt-dpop", AuthenticatesByMutualTls: false, BindsTokensByMutualTls: false),
        new($"{prefix}-pkjwt-mtls", AuthenticatesByMutualTls: false, BindsTokensByMutualTls: true),
        new($"{prefix}-mtls-dpop", AuthenticatesByMutualTls: true, BindsTokensByMutualTls: false),
        new($"{prefix}-mtls-mtls", AuthenticatesByMutualTls: true, BindsTokensByMutualTls: true),
    ];
}
