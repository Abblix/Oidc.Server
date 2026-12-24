// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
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
using Microsoft.AspNetCore.WebUtilities;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 5.5.1.1: an unmet essential acr fails the authentication. Rows run
// inline and through request_uri, as the qualifier is read from a different type on each path.
public class EssentialAcrTests(TestFactory factory) : TestBase(factory)
{
    private const string Alice = "e2e-alice";
    private const string Loa1 = "urn:example:loa1";
    private const string Loa2 = "urn:example:loa2";
    private const string Loa3 = "urn:example:loa3";
    private const string LoginPath = "/login";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_level_no_session_holds_sends_the_user_to_the_login_page(bool throughRequestUri)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa1));

        var location = await AuthorizeForInteractionAsync(
            client, discovery, RequiringLevels(Loa3), interactive: true, throughRequestUri);

        Assert.Equal(LoginPath, location.AbsolutePath);
    }

    // The OpenID Foundation gives this outcome its own code: login_required would send the client to
    // retry what cannot change the answer.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_level_no_session_holds_and_no_interaction_is_refused(bool throughRequestUri)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa1));

        var error = await AuthorizeAndExtractErrorAsync(
            client, discovery, await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri));

        Assert.Equal(ErrorCodes.UnmetAuthenticationRequirements, error);
    }

    // Nobody signed in is not an unmet level: signing in would answer it, so the client is told to try.
    [Fact]
    public async Task No_session_at_all_is_still_login_required()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel();

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri: false));

        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    // A level the session holds, dropped by another condition, is not unmet: reporting it so would stop
    // the client retrying the interaction that would succeed.
    [Fact]
    public async Task A_session_at_the_required_level_dropped_by_max_age_is_login_required()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));

        var request = await RequestAsync(
            client, discovery, RequiringLevels(Loa3), false, throughRequestUri: false);
        request[AuthorizationRequest.Parameters.MaxAge] = "0";

        var error = await AuthorizeAndExtractErrorAsync(client, discovery, request);

        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    // Section 5.5.1 matches levels by exact equality, so a session differing only in case does not hold
    // the level asked for.
    [Fact]
    public async Task A_session_whose_level_differs_only_in_case_does_not_hold_it()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, "URN:EXAMPLE:LOA3"));

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri: false));

        Assert.Equal(ErrorCodes.UnmetAuthenticationRequirements, error);
    }

    // A session recording no level meets no requirement, as selection by acr_values answers for it too.
    [Fact]
    public async Task A_session_recording_no_level_meets_no_requirement()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, null));

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri: false));

        Assert.Equal(ErrorCodes.UnmetAuthenticationRequirements, error);
    }

    // Asserted as a literal, because every other row compares two copies of the same constant.
    [Fact]
    public async Task The_refusal_carries_the_code_the_specification_defines()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa1));

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri: false));

        Assert.Equal(ErrorCodes.UnmetAuthenticationRequirements, error);
    }

    [Fact]
    public async Task A_single_requested_value_the_session_holds_completes()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));

        var (verifier, challenge) = GeneratePkcePair();
        var request = await RequestAsync(
            client, discovery, RequiringValue(Loa3), false, throughRequestUri: false, challenge);

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, request);
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();
        Assert.Equal(Loa3, DecodeJwtPayload(idToken)[IanaClaimTypes.Acr]!.GetValue<string>());
    }

    // Section 5.5.1: a single value requires a level as much as a one-member values does.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_single_requested_value_behaves_as_a_choice_of_one(bool throughRequestUri)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa1));

        var error = await AuthorizeAndExtractErrorAsync(
            client, discovery, await RequestAsync(client, discovery, RequiringValue(Loa3), false, throughRequestUri));

        Assert.Equal(ErrorCodes.UnmetAuthenticationRequirements, error);
    }

    // The session holds the level value names, so the contradiction between the qualifiers is what
    // refuses this, not the authentication.
    [Fact]
    public async Task Qualifiers_naming_no_common_level_are_an_invalid_request()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));

        var error = await AuthorizeAndExtractErrorAsync(
            client,
            discovery,
            await RequestAsync(client, discovery, Contradictory(), false, throughRequestUri: false));

        Assert.Equal(ErrorCodes.InvalidRequest, error);
    }

    [Fact]
    public async Task Qualifiers_naming_no_common_level_are_refused_when_the_request_is_pushed()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));
        Assert.NotNull(discovery.PushedAuthorizationRequestEndpoint);

        var form = await RequestAsync(client, discovery, Contradictory(), false, throughRequestUri: false);
        form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        var response = await client.PostAsync(
            discovery.PushedAuthorizationRequestEndpoint,
            new FormUrlEncodedContent(form),
            TestContext.Current.CancellationToken);

        var body = JsonNode.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    private static string Contradictory() => JsonSerializer.Serialize(
        new { id_token = new { acr = new { essential = true, value = Loa3, values = new[] { Loa1 } } } });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_level_the_session_holds_completes_and_the_token_states_it(bool throughRequestUri)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));

        var (verifier, challenge) = GeneratePkcePair();
        var request = await RequestAsync(
            client, discovery, RequiringLevels(Loa1, Loa3), false, throughRequestUri, challenge);

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, request);
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();
        Assert.Equal(Loa3, DecodeJwtPayload(idToken)[IanaClaimTypes.Acr]!.GetValue<string>());
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2: an individual acr request overrides
    // default_acr_values.
    [Theory]
    [InlineData(Loa1, true)]
    [InlineData(Loa1, false)]
    [InlineData(Loa3, false)]
    public async Task A_level_the_session_holds_completes_whatever_the_client_registered_as_default(
        string defaultLevel, bool throughRequestUri)
    {
        await using var host = CreateHost(out var sessions, defaultLevel);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));

        var code = await AuthorizeAndExtractCodeAsync(
            client, discovery, await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri));

        Assert.NotEmpty(code);
    }

    [Fact]
    public async Task A_level_no_session_holds_is_unmet_whatever_the_client_registered_as_default()
    {
        await using var host = CreateHost(out var sessions, Loa2);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa1));

        var error = await AuthorizeAndExtractErrorAsync(
            client, discovery, await RequestAsync(client, discovery, RequiringLevels(Loa3), false, false));

        Assert.Equal(ErrorCodes.UnmetAuthenticationRequirements, error);
    }

    // acr_values are the request's own, so they judge the sessions beside the essential acr.
    [Fact]
    public async Task A_level_the_session_holds_does_not_excuse_acr_values_naming_another()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInAtLevel((Alice, Loa3));

        var request = await RequestAsync(client, discovery, RequiringLevels(Loa3), false, throughRequestUri: false);
        request[AuthorizationRequest.Parameters.AcrValues] = Loa1;

        Assert.Equal(ErrorCodes.LoginRequired, await AuthorizeAndExtractErrorAsync(client, discovery, request));
    }

    private static string RequiringLevels(params string[] levels) =>
        JsonSerializer.Serialize(new { id_token = new { acr = new { essential = true, values = levels } } });

    private static string RequiringValue(string level) =>
        JsonSerializer.Serialize(new { id_token = new { acr = new { essential = true, value = level } } });

    private static async Task<Dictionary<string, string>> RequestAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string claims,
        bool interactive,
        bool throughRequestUri,
        string? codeChallenge = null)
    {
        var (_, challenge) = GeneratePkcePair();
        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = codeChallenge ?? challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            [AuthorizationRequest.Parameters.Claims] = claims,
        };

        if (!interactive)
            parameters[AuthorizationRequest.Parameters.Prompt] = Prompts.None;

        if (!throughRequestUri)
            return parameters;

        var pushed = await PushAsync(client, discovery, parameters);
        return new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.RequestUri] = pushed,
        };
    }

    private static async Task<string> PushAsync(
        HttpClient client, DiscoveryDocument discovery, Dictionary<string, string> parameters)
    {
        Assert.NotNull(discovery.PushedAuthorizationRequestEndpoint);

        var form = new Dictionary<string, string>(parameters)
        {
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };

        var response = await client.PostAsync(
            discovery.PushedAuthorizationRequestEndpoint,
            new FormUrlEncodedContent(form),
            TestContext.Current.CancellationToken);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"pushing the request failed: {(int)response.StatusCode} {body}");

        return JsonNode.Parse(body)![PushedAuthorizationResponse.Parameters.RequestUri]!.GetValue<string>();
    }

    private static async Task<Uri> AuthorizeForInteractionAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string claims,
        bool interactive,
        bool throughRequestUri)
    {
        var parameters = await RequestAsync(client, discovery, claims, interactive, throughRequestUri);
        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters);

        var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"/authorize answered {(int)response.StatusCode}, expected a redirect. Body: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        return response.Headers.Location
               ?? throw new InvalidOperationException("/authorize redirected without a Location header");
    }

    private WebApplicationFactory<Program> CreateHost(
        out MutableAuthSessionService sessions, string? defaultLevel = null)
    {
        var stub = new MutableAuthSessionService(TimeProvider.System);
        sessions = stub;

        return Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(stub));
                if (defaultLevel is not null)
                    services.PostConfigure<TestTenantSettings>(tenant => tenant.Clients =
                        [.. tenant.Clients.Select(client => client with { DefaultAcrValues = [defaultLevel] })]);
            }));
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
