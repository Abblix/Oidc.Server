// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 5.3.3 returns an error as RFC 6750 section 3 defines it.
public class UserInfoErrorResponseTests(TestFactory factory) : TestBase(factory)
{
    private async Task<(HttpClient Client, Uri Endpoint)> EndpointAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        return (client, discovery.UserInfoEndpoint!);
    }

    private static async Task<HttpResponseMessage> GetAsync(
        HttpClient client, Uri endpoint, AuthenticationHeaderValue? authorization)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        request.Headers.Authorization = authorization;
        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    // RFC 6750 section 3.1: an unsupported authentication method lacks authentication information, and the server
    // "SHOULD NOT include an error code or other error information".
    [Fact]
    public async Task An_unsupported_scheme_is_challenged_as_a_request_without_credentials()
    {
        var (client, endpoint) = await EndpointAsync();

        var withoutCredentials = await GetAsync(client, endpoint, authorization: null);
        var withUnsupportedScheme = await GetAsync(
            client, endpoint, new AuthenticationHeaderValue(TokenTypes.Basic, "dXNlcjpwYXNz"));

        Assert.Equal(HttpStatusCode.Unauthorized, withUnsupportedScheme.StatusCode);
        Assert.Equal(
            withoutCredentials.Headers.WwwAuthenticate.Select(challenge => challenge.ToString()),
            withUnsupportedScheme.Headers.WwwAuthenticate.Select(challenge => challenge.ToString()));
    }

    // RFC 6750 section 2.1 requires a token after "Bearer", so without one the request is malformed: 400 (section 3.1).
    [Fact]
    public async Task A_bearer_header_without_a_token_is_an_invalid_request()
    {
        var (client, endpoint) = await EndpointAsync();

        var response = await GetAsync(client, endpoint, new AuthenticationHeaderValue(TokenTypes.Bearer));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorResponseReader.ErrorCodeOf(response));
    }
}
