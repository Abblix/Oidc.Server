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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Net.Http.Headers;
using Xunit;
using EndSessionParameters = Abblix.Oidc.Server.Model.EndSessionRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// OpenID Connect RP-Initiated Logout 1.0 section 2: the server "MUST ask the End-User this question if an
/// id_token_hint was not provided or if the supplied ID Token does not belong to the current OP session with
/// the RP and/or currently logged in End-User".
/// </summary>
public class LogoutConfirmationTests(TestFactory factory) : TestBase(factory)
{
    private const string Alice = "e2e-alice";
    private const string Bob = "e2e-bob";
    private const string FirstSession = "session-1";
    private const string SecondSession = "session-2";

    [Theory]
    [InlineData(Alice, FirstSession, true)]
    [InlineData(Alice, SecondSession, false)]
    [InlineData(Bob, FirstSession, false)]
    [InlineData(Bob, SecondSession, false)]
    public async Task A_hint_ends_the_session_it_was_issued_in(string subject, string sessionId, bool ends)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var hint = await IssueHintAsync(client, discovery, sessions);

        sessions.SignedInto(subject, sessionId);
        var response = await EndSessionAsync(client, discovery, hint: hint);

        if (ends)
            await AssertEndedAsync(host, sessions, response);
        else
            await AssertAskedAsync(host, sessions, response);
    }

    /// <summary>
    /// The end user's own answer ends the current session, whichever session the hint beside it names.
    /// </summary>
    [Fact]
    public async Task A_confirmed_request_ends_the_current_session_beside_an_earlier_hint()
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var hint = await IssueHintAsync(client, discovery, sessions);

        sessions.SignedInto(Alice, SecondSession);
        var response = await EndSessionAsync(client, discovery, hint: hint, confirmed: true);

        await AssertEndedAsync(host, sessions, response);
    }

    /// <summary>
    /// With nobody signed in there is no session to end and nobody to ask.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Without_a_session_nothing_is_asked(bool withHint)
    {
        await using var host = CreateHost(out var sessions);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var hint = await IssueHintAsync(client, discovery, sessions);

        sessions.SignedInAs();
        var response = await EndSessionAsync(client, discovery, hint: withHint ? hint : null);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public async Task The_answer_is_taken_from_the_method_the_host_requires(bool requirePost, bool byPost, bool ends)
    {
        await using var host = CreateHost(
            out var sessions, options => options.RequirePostForLogoutConfirmation = requirePost);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        sessions.SignedInto(Alice, FirstSession);
        var response = await EndSessionAsync(client, discovery, confirmed: true, byPost: byPost);

        if (ends)
            await AssertEndedAsync(host, sessions, response);
        else
            await AssertAskedAsync(host, sessions, response);
    }

    /// <summary>
    /// A client registered with neither front-channel nor back-channel logout receives ID tokens naming no session,
    /// and its own hint still ends the session it signed in to without a question: section 2 has the server accept a
    /// hint when "the RP identified by the ID Token's aud claim and/or sid claim has a current session".
    /// </summary>
    [Fact]
    public async Task A_hint_of_a_client_without_logout_notifications_ends_its_session_unasked()
    {
        await using var host = Factory.WithWebHostBuilder(_ => { });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var hint = tokens[ResponseParameters.IdToken]!.GetValue<string>();
        Assert.Null(DecodeJwtPayload(hint)[IanaClaimTypes.Sid]);

        var response = await EndSessionAsync(client, discovery, hint: hint);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    /// <summary>
    /// A hint naming no session is held to the session signed in now by its end user, its authentication and its
    /// client. Each of them changed alone leaves the hint unproven to belong to that session, so the end user is asked;
    /// the same hint with the session restored ends it unasked.
    /// </summary>
    [Fact]
    public async Task A_hint_naming_no_session_that_does_not_match_the_current_one_is_asked_about()
    {
        // Whole seconds, as an ID token states the time of the authentication
        var authenticatedAt = DateTimeOffset.FromUnixTimeSeconds(TimeProvider.System.GetUtcNow().ToUnixTimeSeconds());
        var signedIn = new AuthSession(Alice, FirstSession, authenticatedAt, "e2e-test");

        await using var host = CreateHost(Factory, out var sessions);
        sessions.SignedIn(signedIn);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var hint = tokens[ResponseParameters.IdToken]!.GetValue<string>();
        Assert.Null(DecodeJwtPayload(hint)[IanaClaimTypes.Sid]);

        // Another end user signed in to the session the client signed in to
        sessions.SignedIn(signedIn with { Subject = Bob });
        await AssertAskedAsync(host, sessions, await EndSessionAsync(client, discovery, hint: hint));

        // The same end user, authenticated again
        sessions.SignedIn(signedIn with { AuthenticationTime = authenticatedAt.AddSeconds(2) });
        await AssertAskedAsync(host, sessions, await EndSessionAsync(client, discovery, hint: hint));

        // The same end user and authentication, in a session the client never signed in to
        sessions.SignedIn(new AuthSession(Alice, SecondSession, authenticatedAt, "e2e-test"));
        await AssertAskedAsync(host, sessions, await EndSessionAsync(client, discovery, hint: hint));

        sessions.SignedIn(signedIn);
        await AssertEndedAsync(host, sessions, await EndSessionAsync(client, discovery, hint: hint));
    }

    private static async Task<string> IssueHintAsync(
        HttpClient client, DiscoveryDocument discovery, MutableAuthSessionService sessions)
    {
        sessions.SignedInto(Alice, FirstSession);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        return tokens[ResponseParameters.IdToken]!.GetValue<string>();
    }

    private static async Task AssertAskedAsync(
        WebApplicationFactory<Program> host, MutableAuthSessionService sessions, HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode} {body}");
        Assert.Equal(
            ErrorCodes.ConfirmationRequired, JsonNode.Parse(body)![ResponseParameters.Error]!.GetValue<string>());

        Assert.NotNull(await sessions.AuthenticateAsync());
        Assert.False(DeletesTheSessionCookie(host, response));
    }

    private static async Task AssertEndedAsync(
        WebApplicationFactory<Program> host, MutableAuthSessionService sessions, HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(await sessions.AuthenticateAsync());
        Assert.True(DeletesTheSessionCookie(host, response));
    }

    private static bool DeletesTheSessionCookie(WebApplicationFactory<Program> host, HttpResponseMessage response)
    {
        using var scope = host.Services.CreateScope();
        var sessionManagement = scope.ServiceProvider.GetRequiredService<ISessionManagementService>();
        Assert.True(sessionManagement.Enabled);

        var name = scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptions<OidcOptions>>()
            .Value.CheckSessionCookie.Name;
        return response.Headers.TryGetValues(HeaderNames.SetCookie, out var cookies) &&
               cookies.Any(cookie => cookie.StartsWith($"{name}=;", StringComparison.Ordinal));
    }

    private static async Task<HttpResponseMessage> EndSessionAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string? hint = null,
        bool confirmed = false,
        bool byPost = false)
    {
        Assert.NotNull(discovery.EndSessionEndpoint);

        var parameters = new Dictionary<string, string>();
        if (hint is not null)
            parameters[EndSessionParameters.IdTokenHint] = hint;
        if (confirmed)
            parameters[EndSessionParameters.Confirmed] = bool.TrueString;

        return byPost
            ? await client.PostAsync(
                discovery.EndSessionEndpoint,
                new FormUrlEncodedContent(parameters),
                TestContext.Current.CancellationToken)
            : await client.GetAsync(
                QueryHelpers.BuildUri(discovery.EndSessionEndpoint, parameters),
                TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// A host whose client uses the session at logout, so the hint it is issued names the session.
    /// </summary>
    private WebApplicationFactory<Program> CreateHost(
        out MutableAuthSessionService sessions, Action<OidcOptions>? configure = null)
        => CreateHost(Factory.WithSessionLogout(), out sessions, configure);

    private static WebApplicationFactory<Program> CreateHost(
        WebApplicationFactory<Program> factory,
        out MutableAuthSessionService sessions,
        Action<OidcOptions>? configure = null)
    {
        var stub = new MutableAuthSessionService(TimeProvider.System);
        sessions = stub;

        return factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(stub));
                if (configure is not null)
                    services.PostConfigure(configure);
            }));
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
