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
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 Section 3.1.2.2 puts id_token_hint and a requested sub under one requirement. The host holds
// two signed-in users, the only arrangement where ignoring the request is observable.
public class RequestedEndUserTests(TestFactory factory) : TestBase(factory)
{
    private const string Alice = "e2e-alice";
    private const string Bob = "e2e-bob";

    // Success alone measures nothing, so the subject is asserted; control: Two_sessions_without_a_hint_refuse_to_choose.
    [Theory]
    [InlineData(Alice)]
    [InlineData(Bob)]
    public async Task A_hint_picks_the_user_it_names(string hinted)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        // One session at a time first, because a hint has to be an ID token this server issued and two
        // signed-in users are exactly the case the endpoint refuses to answer without one.
        sessions.SignedInAs(hinted);
        var hint = IdTokenOf(await ObtainConfidentialOfflineTokensAsync(client, discovery));

        sessions.SignedInAs(Alice, Bob);
        var tokens = await SilentlyRenewAsync(client, discovery, hint);

        Assert.Equal(hinted, SubjectOf(tokens));
    }

    // Control: a server ignoring the hint would pass the hint cases when its own choice happened to match.
    [Fact]
    public async Task Two_sessions_without_a_hint_refuse_to_choose()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice, Bob);

        var error = await AuthorizeAndExtractErrorAsync(client, discovery, SilentRenewal().Request);

        Assert.Equal(ErrorCodes.AccountSelectionRequired, error);
    }

    // OpenID Connect Core 1.0 Section 3.1.2.1: with no one logged in the server "MUST return an error".
    [Fact]
    public async Task A_hint_naming_nobody_signed_in_answers_login_required()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice);
        var hint = IdTokenOf(await ObtainConfidentialOfflineTokensAsync(client, discovery));

        sessions.SignedInAs(Bob);

        var error = await AuthorizeAndExtractErrorAsync(client, discovery, With(SilentRenewal(), AuthorizationRequest.Parameters.IdTokenHint, hint));

        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    // RFC 6749 Section 4.1.2.1 leaves a bare error page only for a missing or invalid redirect URI, so a validator
    // placed before the redirect URI is established cannot refuse correctly.
    [Fact]
    public async Task An_unusable_hint_is_refused_by_redirect_not_by_an_error_page()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice);

        var error = await AuthorizeAndExtractErrorAsync(
            client, discovery, With(SilentRenewal(), AuthorizationRequest.Parameters.IdTokenHint, "not-a-token"));

        Assert.Equal(ErrorCodes.InvalidRequest, error);
    }

    // OpenID Connect Core 1.0 Section 5.5.1: "If the Claim was sub, a mismatch MUST cause the authentication to fail".
    [Theory]
    [InlineData(Alice)]
    [InlineData(Bob)]
    public async Task A_requested_subject_picks_the_user_it_names(string requested)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice, Bob);
        var (request, verifier) = SilentRenewal();
        var code = await AuthorizeAndExtractCodeAsync(
            client,
            discovery,
            With((request, verifier), AuthorizationRequest.Parameters.Claims, RequestingSubject(requested)));

        var tokens = await RedeemAsync(client, discovery, code, verifier);

        Assert.Equal(requested, SubjectOf(tokens));
    }

    [Fact]
    public async Task A_requested_subject_nobody_signed_in_answers_login_required()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice, Bob);

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            With(SilentRenewal(), AuthorizationRequest.Parameters.Claims, RequestingSubject("e2e-carol")));

        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    // Both users are signed in, so a server ignoring either parameter would answer for a user the other ruled out.
    [Fact]
    public async Task The_two_parameters_naming_different_users_answer_login_required()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice);
        var hint = IdTokenOf(await ObtainConfidentialOfflineTokensAsync(client, discovery));

        sessions.SignedInAs(Alice, Bob);
        var request = With(SilentRenewal(), AuthorizationRequest.Parameters.IdTokenHint, hint);
        request[AuthorizationRequest.Parameters.Claims] = RequestingSubject(Bob);

        var error = await AuthorizeAndExtractErrorAsync(client, discovery, request);

        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    // OpenID Connect Core 1.0 Section 5.5.1 mismatch: refused outright, since an empty set of acceptable subjects
    // reaching the session filter is one condition away from being read as no condition at all.
    [Fact]
    public async Task One_request_whose_qualifiers_disagree_is_an_invalid_request()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice, Bob);

        var claims = JsonSerializer.Serialize(
            new { id_token = new { sub = new { value = Alice, values = new[] { Bob } } } });

        var error = await AuthorizeAndExtractErrorAsync(
            client, discovery, With(SilentRenewal(), AuthorizationRequest.Parameters.Claims, claims));

        Assert.Equal(ErrorCodes.InvalidRequest, error);
    }

    [Fact]
    public async Task A_requested_subject_that_is_not_a_string_is_an_invalid_request()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAs(Alice);

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            With(SilentRenewal(), AuthorizationRequest.Parameters.Claims,
                JsonSerializer.Serialize(new { id_token = new { sub = new { value = 42 } } })));

        Assert.Equal(ErrorCodes.InvalidRequest, error);
    }

    private static async Task<JsonObject> RedeemAsync(
        HttpClient client, DiscoveryDocument discovery, string code, string verifier) =>
        await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static async Task<JsonObject> SilentlyRenewAsync(
        HttpClient client, DiscoveryDocument discovery, string hint)
    {
        var (request, verifier) = SilentRenewal();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, With((request, verifier), AuthorizationRequest.Parameters.IdTokenHint, hint));

        return await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
    }

    private static Dictionary<string, string> With(
        (Dictionary<string, string> Request, string Verifier) renewal, string parameter, string value)
    {
        renewal.Request[parameter] = value;
        return renewal.Request;
    }

    // The shape OpenID Connect Core 1.0 Section 5.5 puts on the wire.
    private static string RequestingSubject(string subject) =>
        JsonSerializer.Serialize(new { id_token = new { sub = new { value = subject } } });

    // The verifier travels beside the request: put inside it, it would be sent as a query parameter the server ignores.
    private static (Dictionary<string, string> Request, string Verifier) SilentRenewal()
    {
        var (verifier, challenge) = GeneratePkcePair();

        return (new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.Prompt] = Prompts.None,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        }, verifier);
    }

    private static string IdTokenOf(JsonObject tokens) =>
        tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

    private static string SubjectOf(JsonObject tokens) =>
        DecodeJwtPayload(IdTokenOf(tokens))[IanaClaimTypes.Sub]!.GetValue<string>();

    private WebApplicationFactory<Program> CreateHost(out MutableAuthSessionService sessions)
    {
        var stub = new MutableAuthSessionService(TimeProvider.System);
        sessions = stub;

        return Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(stub))));
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
