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
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class ClientIdMetadataDocumentTests
{
    // One request looks the client up at several steps yet fetches a refused document once: section 6.2
    // forbids caching errors and invalid documents, not holding the refusal for the request that judged it.
    [Theory]
    [InlineData(Arrival.Query, Unavailable.NotFound)]
    [InlineData(Arrival.Query, Unavailable.AnotherClientId)]
    [InlineData(Arrival.Query, Unavailable.SharedSecret)]
    [InlineData(Arrival.RequestObject, Unavailable.NotFound)]
    [InlineData(Arrival.RequestUri, Unavailable.NotFound)]
    [InlineData(Arrival.Pushed, Unavailable.NotFound)]
    [InlineData(Arrival.Pushed, Unavailable.AnotherClientId)]
    public async Task ARefusedDocument_IsFetchedOncePerRequest(Arrival arrival, Unavailable why)
    {
        Arrange(why);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await SendAsync(client, discovery, arrival);

        Assert.False(response.IsSuccessStatusCode);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    // Section 6.2 "MUST NOT cache error responses", so the refusal dies with the request.
    [Theory]
    [InlineData(Unavailable.NotFound)]
    [InlineData(Unavailable.AnotherClientId)]
    public async Task ARefusedDocument_IsFetchedAgainByTheNextRequest(Unavailable why)
    {
        Arrange(why);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using (await SendAsync(client, discovery, Arrival.Query))
            Assert.Equal(1, _origin.RequestsTo(ClientId));

        using (await SendAsync(client, discovery, Arrival.Query))
            Assert.Equal(2, _origin.RequestsTo(ClientId));
    }

    // A no-store document is fetched at each lookup (section 6.2 respects HTTP cache headers),
    // yet once per request, up to the response JWT that answers it (JARM section 2.1).
    [Fact]
    public async Task AValidDocumentNoCacheHolds_IsFetchedOncePerRequest_UpToItsResponseJwt()
    {
        _origin.Serve(ClientId, PublicClientDocument().ToJsonString(), "no-store");
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        for (var request = 1; request <= 2; request++)
        {
            var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
            parameters[AuthorizationRequest.Parameters.Prompt] = Prompts.None;
            parameters[AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.QueryJwt;

            using var response = await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);
            Assert.NotNull(System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query)[ResponseParameters.Response]);
            Assert.Equal(request, _origin.RequestsTo(ClientId));
        }
    }

    // Both assertion methods find the client through the lookup the request shares.
    [Fact]
    public async Task ARefusedDocument_IsFetchedOnceByAPushedRequestWithAPrivateKeyAssertion()
    {
        Arrange(Unavailable.NotFound);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var key = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        parameters[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        parameters[ClientRequest.Parameters.ClientAssertion] =
            await ClientSecretJwtAssertion.IssueWithKeyAsync(ClientId, key, discovery.Issuer.OriginalString);

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.PushedAuthorizationRequestEndpoint!, parameters);

        Assert.False(response.IsSuccessStatusCode);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    // A pushed request is judged on the client its authentication found, so the push fetches once.
    [Fact]
    public async Task AValidDocumentNoCacheHolds_IsFetchedOnceByAPushedRequest()
    {
        _origin.Serve(ClientId, PublicClientDocument().ToJsonString(), "no-store");
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await SendAsync(client, discovery, Arrival.Pushed);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    [Fact]
    public async Task ARefusedDocument_IsFetchedOnceByAPushedRequestWithASecretAssertion()
    {
        Arrange(Unavailable.NotFound);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var key = JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS256);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        parameters[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        parameters[ClientRequest.Parameters.ClientAssertion] =
            await ClientSecretJwtAssertion.IssueWithKeyAsync(ClientId, key, discovery.Issuer.OriginalString);

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.PushedAuthorizationRequestEndpoint!, parameters);

        Assert.False(response.IsSuccessStatusCode);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    // A certificate on the connection offers the push to the mutual TLS methods too.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADocument_IsFetchedOnceByAPushedRequestOverAConnectionWithACertificate(bool valid)
    {
        if (valid)
            _origin.Serve(ClientId, PublicClientDocument().ToJsonString(), "no-store");
        else
            Arrange(Unavailable.NotFound);

        await using var host = CreateHost();
        var discovery = await FetchDiscoveryAsync(CreateClientFor(host));

        var key = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        if (!valid)
        {
            parameters[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
            parameters[ClientRequest.Parameters.ClientAssertion] =
                await ClientSecretJwtAssertion.IssueWithKeyAsync(ClientId, key, discovery.Issuer.OriginalString);
        }

        var (status, _) = await PostWithCertificateAsync(host, discovery.PushedAuthorizationRequestEndpoint!, parameters);

        Assert.Equal(valid, status == StatusCodes.Status201Created);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    // The test server's HTTP client cannot present a TLS client certificate, so the context is built directly.
    private static async Task<(int Status, string Body)> PostWithCertificateAsync(
        WebApplicationFactory<Program> host, Uri endpoint, Dictionary<string, string> form)
    {
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=client", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(TimeProvider.System.GetUtcNow().AddDays(-1), TimeProvider.System.GetUtcNow().AddDays(1));
        using var content = new FormUrlEncodedContent(form);
        var body = await content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);

        var context = await host.Server.SendAsync(
            http =>
            {
                http.Connection.ClientCertificate = certificate;
                http.Request.Method = HttpMethods.Post;
                http.Request.Scheme = endpoint.Scheme;
                http.Request.Host = new HostString(endpoint.Authority);
                http.Request.Path = endpoint.AbsolutePath;
                http.Request.ContentType = content.Headers.ContentType!.ToString();
                http.Request.Body = new MemoryStream(body);
            },
            TestContext.Current.CancellationToken);

        using var reader = new StreamReader(context.Response.Body);
        return (context.Response.StatusCode, await reader.ReadToEndAsync(TestContext.Current.CancellationToken));
    }

    // An unavailable document is not cached either (section 6.2), so each request asks once;
    // it is refused without a redirect (section 6.1).
    [Fact]
    public async Task ADocumentUnavailableForNow_IsFetchedOncePerRequest()
    {
        _origin.Answer(ClientId, () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        for (var request = 1; request <= 2; request++)
        {
            using var response = await SendAsync(client, discovery, Arrival.Query);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(response.Headers.Location);
            Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
            Assert.Equal(request, _origin.RequestsTo(ClientId));
        }
    }

    private static Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        Arrival arrival,
        string clientId = ClientId)
    {
        var parameters = CodeFlowParameters(clientId, GeneratePkcePair().Challenge);
        switch (arrival)
        {
            case Arrival.Query:
                return client.GetAsync(
                    QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                    TestContext.Current.CancellationToken);

            case Arrival.RequestObject:
                return client.GetAsync(
                    QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
                    {
                        [AuthorizationRequest.Parameters.ClientId] = clientId,
                        [AuthorizationRequest.Parameters.Request] = Unsecured(parameters),
                    }),
                    TestContext.Current.CancellationToken);

            case Arrival.RequestUri:
                return client.GetAsync(
                    QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
                    {
                        [AuthorizationRequest.Parameters.ClientId] = clientId,
                        [AuthorizationRequest.Parameters.RequestUri] = "https://client.example.com/oauth/request.jwt",
                    }),
                    TestContext.Current.CancellationToken);

            case Arrival.Pushed:
                return FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters);

            default:
                throw new ArgumentOutOfRangeException(nameof(arrival), arrival, null);
        }
    }

    private static string Unsecured(Dictionary<string, string> parameters)
    {
        var claims = new JsonObject();
        foreach (var (name, value) in parameters)
            claims[name] = value;

        var header = new JsonObject { [JwtClaimTypes.Algorithm] = SigningAlgorithms.None };
        return string.Join(
            '.',
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header.ToJsonString())),
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims.ToJsonString())),
            string.Empty);
    }

    public enum Arrival
    {
        Query,
        RequestObject,
        RequestUri,
        Pushed,
    }
}
