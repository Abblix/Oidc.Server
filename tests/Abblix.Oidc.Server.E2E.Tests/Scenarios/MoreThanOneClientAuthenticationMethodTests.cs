// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Xunit;
using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 2.3 forbids more than one client authentication method, and section 5.2 answers it 400
// invalid_request, at every endpoint authenticating the client and whichever client the credentials name.
public class MoreThanOneClientAuthenticationMethodTests(TestFactory factory) : TestBase(factory)
{
    public enum MethodPair
    {
        BasicHeaderAndBodySecret,

        AssertionAndBodySecret,

        BasicHeaderAndAssertion,
    }

    public static TheoryData<string, MethodPair> EndpointsAndPairs()
    {
        string[] endpoints =
        [
            nameof(DiscoveryDocument.TokenEndpoint),
            nameof(DiscoveryDocument.IntrospectionEndpoint),
            nameof(DiscoveryDocument.RevocationEndpoint),
            nameof(DiscoveryDocument.PushedAuthorizationRequestEndpoint),
            nameof(DiscoveryDocument.DeviceAuthorizationEndpoint),
            nameof(DiscoveryDocument.BackChannelAuthenticationEndpoint),
        ];

        var data = new TheoryData<string, MethodPair>();
        foreach (var endpoint in endpoints)
        {
            foreach (var pair in Enum.GetValues<MethodPair>())
                data.Add(endpoint, pair);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(EndpointsAndPairs))]
    public async Task Client_authenticating_endpoint_with_two_methods_is_an_invalid_request(
        string endpointName, MethodPair pair)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var endpoint = (Uri?)typeof(DiscoveryDocument).GetProperty(endpointName)!.GetValue(discovery);
        Assert.NotNull(endpoint);

        using var request = await RequestAsync(endpoint, discovery, pair);

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    // Refused before any credential is checked, so the assertion is not spent as a replay (RFC 7523 section 3 item 7).
    [Fact]
    public async Task Assertion_refused_beside_a_secret_is_not_spent()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var assertion = await ClientSecretJwtAssertion.IssueAsync(discovery.Issuer.OriginalString);

        var form = ClientCredentialsGrant();
        AddAssertion(form, assertion);
        AddBodySecret(form, TestConstants.ClientSecretJwtClientId, TestConstants.ClientSecretJwtSecret);
        using (var refused = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form))
            await AssertInvalidRequestAsync(refused);

        var alone = ClientCredentialsGrant();
        AddAssertion(alone, assertion);
        using var served = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, alone);
        var raw = await served.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(served.StatusCode == HttpStatusCode.OK, $"{(int)served.StatusCode}: {raw}");
    }

    // RFC 8705 sections 2 and 4: for a client_secret_basic client a certificate binds tokens and is not a second method.
    [Fact]
    public async Task Certificate_of_a_client_authenticating_otherwise_is_not_a_second_method()
    {
        var discovery = await FetchDiscoveryAsync(CreateClient());
        var credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(
            $"{TestConstants.ClientSecretBasicClientId}:{TestConstants.ConfidentialClientSecret}"));

        var (status, raw) = await SendWithCertificateAsync(
            discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [ClientRequest.Parameters.ClientId] = TestConstants.ClientSecretBasicClientId,
            },
            $"{TokenTypes.Basic} {credentials}");

        Assert.True(status == StatusCodes.Status200OK, $"{status}: {raw}");
    }

    // A certificate beside an unknown client_id is no credential (RFC 8705 section 2): 400 (RFC 9701 section 5).
    [Fact]
    public async Task Introspection_with_only_a_certificate_of_an_unknown_client_authenticates_no_caller()
    {
        var discovery = await FetchDiscoveryAsync(CreateClient());
        Assert.NotNull(discovery.IntrospectionEndpoint);

        var (status, raw) = await SendWithCertificateAsync(
            discovery.IntrospectionEndpoint,
            new Dictionary<string, string>
            {
                [IntrospectionRequest.Parameters.Token] = "any",
                [ClientRequest.Parameters.ClientId] = "no-such-client",
            });

        Assert.True(status == StatusCodes.Status400BadRequest, $"{status}: {raw}");
    }

    // The test server's HTTP client cannot present a TLS client certificate.
    private async Task<(int Status, string Body)> SendWithCertificateAsync(
        Uri endpoint, Dictionary<string, string> form, string? authorization = null)
    {
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=client", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(TimeProvider.System.GetUtcNow().AddDays(-1), TimeProvider.System.GetUtcNow().AddDays(1));
        using var content = new FormUrlEncodedContent(form);
        var body = await content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);

        var context = await Factory.Server.SendAsync(
            http =>
            {
                http.Connection.ClientCertificate = certificate;
                http.Request.Method = HttpMethods.Post;
                http.Request.Scheme = endpoint.Scheme;
                http.Request.Host = new HostString(endpoint.Authority);
                http.Request.Path = endpoint.AbsolutePath;
                if (authorization is not null)
                    http.Request.Headers[HttpRequestHeaders.Authorization] = authorization;
                http.Request.ContentType = content.Headers.ContentType!.ToString();
                http.Request.Body = new MemoryStream(body);
            },
            TestContext.Current.CancellationToken);

        using var reader = new StreamReader(context.Response.Body);
        return (context.Response.StatusCode, await reader.ReadToEndAsync(TestContext.Current.CancellationToken));
    }

    private static async Task<HttpRequestMessage> RequestAsync(Uri endpoint, DiscoveryDocument discovery, MethodPair pair)
    {
        // Chosen so that a server reading only one of the two credentials never answers invalid_request on its own.
        // Check that again for any endpoint or pair added here.
        var form = ClientCredentialsGrant();
        form[IntrospectionRequest.Parameters.Token] = "any";
        form[AuthorizationRequest.Parameters.Scope] = Scopes.OpenId;
        form[AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code;
        form[AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri;
        form[AuthorizationRequest.Parameters.CodeChallenge] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        form[AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256;

        var basicHeader = false;
        switch (pair)
        {
            case MethodPair.BasicHeaderAndBodySecret:
                basicHeader = true;
                AddBodySecret(form, TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret);
                break;

            case MethodPair.AssertionAndBodySecret:
                AddAssertion(form, await ClientSecretJwtAssertion.IssueAsync(discovery.Issuer.OriginalString));
                AddBodySecret(form, TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret);
                break;

            case MethodPair.BasicHeaderAndAssertion:
                basicHeader = true;
                AddAssertion(form, await ClientSecretJwtAssertion.IssueAsync(discovery.Issuer.OriginalString));
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(pair), pair, null);
        }

        var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new FormUrlEncodedContent(form) };
        if (basicHeader)
        {
            var credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(
                $"{TestConstants.ClientSecretBasicClientId}:{TestConstants.ConfidentialClientSecret}"));
            Assert.True(request.Headers.TryAddWithoutValidation(
                HttpRequestHeaders.Authorization, $"{TokenTypes.Basic} {credentials}"));
        }

        return request;
    }

    private static Dictionary<string, string> ClientCredentialsGrant()
        => new() { [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials };

    private static void AddAssertion(Dictionary<string, string> form, string assertion)
    {
        form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        form[ClientRequest.Parameters.ClientAssertion] = assertion;
    }

    private static void AddBodySecret(Dictionary<string, string> form, string clientId, string secret)
    {
        form[ClientRequest.Parameters.ClientId] = clientId;
        form[ClientRequest.Parameters.ClientSecret] = secret;
    }

    private static async Task AssertInvalidRequestAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {raw}");
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ErrorResponse.Parameters.Error]!.GetValue<string>());
    }
}
