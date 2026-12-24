// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// An authorization code is spent only once tokens are issued for it: a request refused for a scope outside its grant
/// or for another redirect URI leaves the code for the corrected request, a code tokens were issued for is refused the
/// next time, and of requests redeeming one code at once exactly one is issued tokens.
/// </summary>
public class AuthorizationCodeRedemptionTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task A_code_refused_a_scope_outside_its_grant_is_redeemed_by_the_corrected_request()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var redeem = await ObtainCodeAsync(client, discovery);

        using var refused = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, [.. redeem, new(TokenRequest.Parameters.Scope, Scopes.Email)]);
        await AssertRefusedAsync(refused, ErrorCodes.InvalidScope);

        using var granted = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redeem);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);

        using var reused = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redeem);
        await AssertRefusedAsync(reused, ErrorCodes.InvalidGrant);
    }

    // RFC 6749 section 4.1.3; compared for a host's own handler of the grant as for the library's
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_code_refused_another_redirect_uri_is_redeemed_by_the_corrected_request(bool hostsOwnHandler)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            if (hostsOwnHandler)
                services.Decorate<IAuthorizationGrantHandler, HostCodeHandler>();
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var redeem = await ObtainCodeAsync(client, discovery);

        using var refused = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [
                .. redeem.Where(parameter => parameter.Key != TokenRequest.Parameters.RedirectUri),
                new(TokenRequest.Parameters.RedirectUri, "https://client.example.com/another"),
            ]);
        await AssertRefusedAsync(refused, ErrorCodes.InvalidGrant);

        using var granted = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redeem);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
    }

    // Reads the code itself and compares no redirect_uri
    private sealed class HostCodeHandler(IAuthorizationGrantHandler others, IAuthorizationCodeService codes)
        : IAuthorizationGrantHandler
    {
        public IEnumerable<string> GrantTypesSupported => others.GrantTypesSupported;

        public Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(
            TokenRequest request, ClientInfo clientInfo, CancellationToken cancellationToken)
            => request is { GrantType: GrantTypes.AuthorizationCode, Code: { } code }
                ? codes.AuthorizeByCodeAsync(code)
                : others.AuthorizeAsync(request, clientInfo, cancellationToken);
    }

    [Fact]
    public async Task A_code_redeemed_by_concurrent_requests_is_redeemed_once()
    {
        const int requests = 8;
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var redeem = await ObtainCodeAsync(client, discovery);

        var responses = await Task.WhenAll(Enumerable.Range(0, requests)
            .Select(_ => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redeem)));
        try
        {
            Assert.Single(responses, response => response.StatusCode == HttpStatusCode.OK);
            foreach (var response in responses.Where(response => response.StatusCode != HttpStatusCode.OK))
                await AssertRefusedAsync(response, ErrorCodes.InvalidGrant);
        }
        finally
        {
            foreach (var response in responses)
                response.Dispose();
        }
    }

    /// <summary>
    /// Authorizes the openid scope alone and returns the form redeeming the code.
    /// </summary>
    private static async Task<KeyValuePair<string, string>[]> ObtainCodeAsync(HttpClient client, Model.DiscoveryDocument discovery)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        return
        [
            new(TokenRequest.Parameters.GrantType, GrantTypes.AuthorizationCode),
            new(TokenRequest.Parameters.Code, code),
            new(TokenRequest.Parameters.RedirectUri, TestConstants.RedirectUri),
            new(TokenRequest.Parameters.CodeVerifier, verifier),
            new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
            new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
        ];
    }

    private static async Task AssertRefusedAsync(HttpResponseMessage response, string error)
    {
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(error, body[ResponseParameters.Error]?.GetValue<string>());
    }
}
