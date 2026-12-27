// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9126 section 2.3 and RFC 8628 section 3.2 answer errors as the token endpoint does (RFC 6749
// section 5.2): a client that used the Authorization header MUST get 401 with a matching challenge.
public class ClientAuthenticationFailureTests(TestFactory factory) : TestBase(factory)
{
    public const string BackChannelAuthentication = nameof(DiscoveryDocument.BackChannelAuthenticationEndpoint);
    public const string DeviceAuthorization = nameof(DiscoveryDocument.DeviceAuthorizationEndpoint);
    public const string PushedAuthorization = nameof(DiscoveryDocument.PushedAuthorizationRequestEndpoint);

    [Theory]
    [InlineData(BackChannelAuthentication)]
    [InlineData(DeviceAuthorization)]
    [InlineData(PushedAuthorization)]
    public async Task Wrong_basic_credentials_are_answered_with_401_invalid_client_and_a_basic_challenge(string endpoint)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var (uri, form) = RequestTo(endpoint, discovery, TestConstants.ConfidentialClientId);
        using var request = new HttpRequestMessage(HttpMethod.Post, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Basic,
            Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{TestConstants.ConfidentialClientId}:wrong-secret")));
        request.Content = new FormUrlEncodedContent(form);

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == TokenTypes.Basic);

        var body = JsonNode.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.Equal(ErrorCodes.InvalidClient, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    public const string Token = nameof(DiscoveryDocument.TokenEndpoint);
    public const string Revocation = nameof(DiscoveryDocument.RevocationEndpoint);
    public const string Introspection = nameof(DiscoveryDocument.IntrospectionEndpoint);

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 3.2.4: a client using no HTTP scheme gets no challenge,
    // and 400, or 401 where the endpoint's specification says so (CIBA Core 1.0 section 13, RFC 7662 2.3).
    [Theory]
    [InlineData(Token, HttpStatusCode.BadRequest)]
    [InlineData(Revocation, HttpStatusCode.BadRequest)]
    [InlineData(PushedAuthorization, HttpStatusCode.BadRequest)]
    [InlineData(DeviceAuthorization, HttpStatusCode.BadRequest)]
    [InlineData(BackChannelAuthentication, HttpStatusCode.Unauthorized)]
    [InlineData(Introspection, HttpStatusCode.Unauthorized)]
    public async Task A_wrong_secret_in_the_body_is_answered_invalid_client_without_a_challenge(
        string endpoint, HttpStatusCode expected)
    {
        using var response = await PostWithAWrongSecretAsync(endpoint, TestConstants.ConfidentialClientId);

        Assert.Equal(expected, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
        var body = JsonNode.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.Equal(ErrorCodes.InvalidClient, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // The challenge reads the request alone, so the answer tells nothing
    // of how the named client authenticates, or whether it exists.
    [Theory]
    [InlineData(Token, HttpStatusCode.BadRequest)]
    [InlineData(Revocation, HttpStatusCode.BadRequest)]
    [InlineData(PushedAuthorization, HttpStatusCode.BadRequest)]
    [InlineData(DeviceAuthorization, HttpStatusCode.BadRequest)]
    [InlineData(Introspection, HttpStatusCode.Unauthorized)]
    [InlineData(BackChannelAuthentication, HttpStatusCode.Unauthorized)]
    public async Task A_basic_client_failing_without_the_header_is_not_challenged(string endpoint, HttpStatusCode expected)
    {
        using var response = await PostWithAWrongSecretAsync(endpoint, TestConstants.ClientSecretBasicClientId);

        Assert.Equal(expected, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
    }

    private async Task<HttpResponseMessage> PostWithAWrongSecretAsync(string endpoint, string clientId)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var (uri, form) = RequestTo(endpoint, discovery, clientId);
        form[ClientRequest.Parameters.ClientId] = clientId;
        form[ClientRequest.Parameters.ClientSecret] = "wrong-secret";
        return await FormPostHelpers.PostFormAsync(client, uri, form);
    }
}
