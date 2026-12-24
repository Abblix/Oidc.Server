// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Mime;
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
using Microsoft.Net.Http.Headers;
using Xunit;
using EndSessionParameters = Abblix.Oidc.Server.Model.EndSessionRequest.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// The end-session endpoint sends the browser to a URI the caller names, so following a target the
// client never registered would make the issuer's domain an open redirector.
public class EndSessionTests(TestFactory factory) : TestBase(factory)
{
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test post_logout_redirect_uri for the dynamically registered client; not a deployment URL.")]
    private const string RegisteredPostLogoutUri = "https://client.example.com/after-logout";

    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Stand-in for an attacker-controlled target in the open-redirect test; not a deployment URL.")]
    private const string UnregisteredPostLogoutUri = "https://attacker.example.com/harvest";

    private const string LogoutConfirmationPath = "/logout-confirmation";

    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test frontchannel_logout_uri for the dynamically registered client; not a deployment URL.")]
    private static readonly Uri FrontChannelLogoutUri = new("https://client.example.com/front-channel-logout");

    [Fact]
    public async Task A_post_logout_redirect_uri_the_client_never_registered_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var response = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = UnregisteredPostLogoutUri,
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // The status alone is not the property: a redirect that also answered 400 would still move the browser.
        Assert.Null(response.Headers.Location);

        var body = await ReadJsonAsync(response);
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // Refused rather than dropped: dropping it would end the session as if no target had been named.
    [Fact]
    public async Task A_post_logout_redirect_uri_that_is_not_a_uri_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var response = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = "https://[",
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await ReadJsonAsync(response);
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_registered_post_logout_redirect_uri_is_honoured()
    {
        // The accept side: a server that redirected nowhere at all would pass the rejection tests too.
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var response = await EndSessionConfirmedAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
        });

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = AssertRedirectedTo(response, RegisteredPostLogoutUri);

        Assert.Empty(location.Query);
    }

    [Fact]
    public async Task State_is_echoed_back_to_the_post_logout_redirect_target()
    {
        // Without the echoed state a client cannot tell its own logout from a forged arrival at the landing
        // page, which is a logout CSRF.
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var state = Guid.NewGuid().ToString("N");
        var response = await EndSessionConfirmedAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
            [EndSessionParameters.State] = state,
        });

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = AssertRedirectedTo(response, RegisteredPostLogoutUri);

        var echoed = System.Web.HttpUtility.ParseQueryString(location.Query)[EndSessionParameters.State];
        Assert.Equal(state, echoed);
    }

    [Fact]
    public async Task A_logout_nobody_confirmed_ends_nothing()
    {
        // The whole point of the question. A request carrying no answer and no hint reaches the endpoint with the
        // browser's cookie on it, which is what any page on any site can cause. The session has to survive it.
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var form = new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
        };

        await AskedForConfirmationAsync(client, discovery, form);

        // Asked a second time, the server asks again rather than acting: nothing was ended by the first request.
        var confirmation = await AskedForConfirmationAsync(client, discovery, form);

        // A value this server issued ends the session; the same value a second time does not, so a confirmation
        // captured from one page cannot be replayed against the session signed in next.
        var confirmed = await EndSessionAsync(client, discovery, new Dictionary<string, string>(form)
        {
            [EndSessionParameters.Confirmation] = confirmation,
        });
        Assert.Equal(HttpStatusCode.Redirect, confirmed.StatusCode);

        var replayed = await EndSessionAsync(client, discovery, new Dictionary<string, string>(form)
        {
            [EndSessionParameters.Confirmation] = confirmation,
        });
        var body = await ReadJsonAsync(replayed);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
        Assert.Equal(ErrorCodes.ConfirmationRequired, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_made_up_confirmation_ends_nothing()
    {
        // The value has to be one this server issued: a caller that could state its own would be back to ending
        // any session it names.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var response = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
            [EndSessionParameters.Confirmation] = "a-value-nobody-issued",
        });

        var body = await ReadJsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.ConfirmationRequired, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_logout_to_confirm_is_sent_to_the_confirmation_page_whose_answer_ends_the_session()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<TestTenantSettings>(tenant =>
                tenant.LogoutConfirmationUri = new Uri(LogoutConfirmationPath, UriKind.Relative))));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var state = Guid.NewGuid().ToString("N");
        var asked = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
            [EndSessionParameters.State] = state,
        });

        Assert.Equal(HttpStatusCode.SeeOther, asked.StatusCode);
        var page = asked.Headers.Location;
        Assert.NotNull(page);
        Assert.Equal(TestConstants.Issuer + LogoutConfirmationPath, page.GetLeftPart(UriPartial.Path));

        var carried = System.Web.HttpUtility.ParseQueryString(page.Query);
        Assert.Equal(clientId, carried[EndSessionParameters.ClientId]);
        Assert.Equal(RegisteredPostLogoutUri, carried[EndSessionParameters.PostLogoutRedirectUri]);
        Assert.Equal(state, carried[EndSessionParameters.State]);
        Assert.False(string.IsNullOrEmpty(carried[EndSessionParameters.Confirmation]));

        var answered = await EndSessionAsync(
            client, discovery, carried.AllKeys.ToDictionary(name => name!, name => carried[name]!));

        Assert.Equal(HttpStatusCode.Redirect, answered.StatusCode);
        var location = AssertRedirectedTo(answered, RegisteredPostLogoutUri);
        Assert.Equal(state, System.Web.HttpUtility.ParseQueryString(location.Query)[EndSessionParameters.State]);
    }

    [Fact]
    public async Task The_end_session_endpoint_is_published_in_discovery()
    {
        // A conforming client never calls an unadvertised endpoint, which leaves sessions alive on the OP.
        var discovery = await FetchDiscoveryAsync(CreateClient());

        Assert.NotNull(discovery.EndSessionEndpoint);
    }

    [Fact]
    public async Task A_client_with_a_front_channel_logout_uri_is_signed_out_through_a_framed_page()
    {
        var (response, body) = await LogOutAFrontChannelClientAsync(clientId => new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
        });

        Assert.True(response.IsSuccessStatusCode, $"/end_session failed: {(int)response.StatusCode} {body}");
        Assert.Equal(MediaTypeNames.Text.Html, response.Content.Headers.ContentType?.MediaType);
        Assert.Contains(FrontChannelLogoutUri.OriginalString, body);

        var policy = response.Headers.GetValues(HeaderNames.ContentSecurityPolicy).Single();

        // The page frames a third party: the policy denies by default and names that origin, as policies
        // name origins and never paths.
        Assert.Contains("default-src 'none'", policy);
        Assert.Contains(FrontChannelLogoutUri.GetLeftPart(UriPartial.Authority), policy);
        Assert.DoesNotContain("frame-src *", policy);

        // The page frames the clients and is framed by nobody (RFC 9700 section 4.16)
        Assert.Contains("frame-ancestors 'none'", policy);
        Assert.Equal("DENY", response.Headers.GetValues(HeaderNames.XFrameOptions).Single());
    }

    [Fact]
    public async Task A_logout_with_nowhere_to_return_to_answers_no_content()
    {
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery);

        var response = await EndSessionConfirmedAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
        });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Empty(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    // OpenID Connect RP-Initiated Logout 1.0 section 3: with nothing to confirm the address, the OP
    // "MUST NOT perform post-logout redirection", yet the confirmed logout still ends the session.
    [Fact]
    public async Task A_logout_naming_no_client_ends_the_session_and_redirects_nowhere()
    {
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var response = await EndSessionConfirmedAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.PostLogoutRedirectUri] = UnregisteredPostLogoutUri,
            [EndSessionParameters.State] = "af0ifjsldkj",
        });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task A_logout_naming_no_client_with_no_session_answers_no_content()
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.Replace(
                ServiceDescriptor.Singleton<IAuthSessionService>(new MutableAuthSessionService(TimeProvider.System)))));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var response = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.PostLogoutRedirectUri] = UnregisteredPostLogoutUri,
            [EndSessionParameters.State] = "af0ifjsldkj",
        });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task A_logout_naming_no_client_notifies_through_a_page_that_navigates_nowhere()
    {
        var (response, body) = await LogOutAFrontChannelClientAsync(_ => new Dictionary<string, string>
        {
            [EndSessionParameters.PostLogoutRedirectUri] = RegisteredPostLogoutUri,
        });

        Assert.True(response.IsSuccessStatusCode, $"/end_session failed: {(int)response.StatusCode} {body}");
        Assert.Contains(FrontChannelLogoutUri.OriginalString, body);
        Assert.DoesNotContain(RegisteredPostLogoutUri, body);
    }

    // An ID token names the client in aud (OpenID Connect Core 1.0 section 2), so logout by hint depends
    // on this endpoint accepting an audience other than the issuer.
    [Fact]
    public async Task A_logout_identifies_the_client_from_the_id_token_hint_alone()
    {
        // The client uses the session at logout, so its hint names the session and the logout needs no confirmation
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

        // No client_id: the endpoint has to take it from the hint's audience.
        var response = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.IdTokenHint] = idToken,
        });

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode is HttpStatusCode.NoContent or HttpStatusCode.Redirect,
            $"/end_session refused a valid id_token_hint: {(int)response.StatusCode} {body}");
    }

    // RP-Initiated Logout 1.0 section 2: a hint of an RP with a current session is accepted unasked, here
    // for a client whose ID tokens name no session.
    [Fact]
    public async Task A_hint_of_a_client_without_logout_notifications_ends_its_session_unasked()
    {
        // On its own host: the session the client signs in to is kept per host
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();
        Assert.Null(DecodeJwtPayload(idToken)[IanaClaimTypes.Sid]);

        var response = await EndSessionAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.IdTokenHint] = idToken,
        });

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode is HttpStatusCode.NoContent,
            $"the hint should end the session unasked, got {(int)response.StatusCode} {body}");
    }

    // RP-Initiated Logout 1.0 section 2: the OP "MUST ask the End-User" about a hint not of the current
    // session. Each case changes one thing, and the restored session at the end shows each was owed to it.
    [Fact]
    public async Task A_hint_naming_no_session_that_does_not_match_the_current_one_is_asked_about()
    {
        // Whole seconds, as an ID token states the time of the authentication
        var authenticatedAt = DateTimeOffset.FromUnixTimeSeconds(TimeProvider.System.GetUtcNow().ToUnixTimeSeconds());
        var signedIn = new AuthSession("hint-subject", "hint-session", authenticatedAt, "e2e-test");

        var sessions = new MutableAuthSessionService(TimeProvider.System);
        sessions.SignedIn(signedIn);
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.Replace(
                ServiceDescriptor.Singleton<IAuthSessionService>(sessions))));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var idToken = (await ObtainConfidentialOfflineTokensAsync(client, discovery))
            [TokenResponse.Parameters.IdToken]!.GetValue<string>();
        Assert.Null(DecodeJwtPayload(idToken)[IanaClaimTypes.Sid]);
        var hint = new Dictionary<string, string> { [EndSessionParameters.IdTokenHint] = idToken };

        // Another end user signed in to the session the client signed in to
        sessions.SignedIn(signedIn with { Subject = "somebody-else" });
        await AskedForConfirmationAsync(client, discovery, hint);

        // The same end user, authenticated again
        sessions.SignedIn(signedIn with { AuthenticationTime = authenticatedAt.AddSeconds(2) });
        await AskedForConfirmationAsync(client, discovery, hint);

        // The same end user and authentication, in a session the client never signed in to
        sessions.SignedIn(signedIn with { SessionId = "another-session" });
        await AskedForConfirmationAsync(client, discovery, hint);

        sessions.SignedIn(signedIn);
        var response = await EndSessionAsync(client, discovery, hint);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    private async Task<(HttpResponseMessage Response, string Body)> LogOutAFrontChannelClientAsync(
        Func<string, Dictionary<string, string>> logoutParameters)
    {
        // A host of its own: authorizing adds the client to the host's session for good, and later logout
        // tests on a shared host would get this framed page instead of a redirect.
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);

        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterFrontChannelLogoutClientAsync(client, discovery);

        // Authorizing is what ties the client to the session; without it the OP has nobody to notify.
        var (_, challenge) = GeneratePkcePair();
        await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(clientId, challenge));

        var response = await EndSessionConfirmedAsync(client, discovery, logoutParameters(clientId));
        return (response, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    // The logout question is kept per session, so on a shared host another request could replace the value
    // this test's answer carries.
    private WebApplicationFactory<Program> CreateOwnHost() => Factory.WithWebHostBuilder(_ => { });

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static async Task<string> RegisterFrontChannelLogoutClientAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.ClientName] = "front-channel-logout-rp",
            [RegistrationMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
            [RegistrationMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
            [RegistrationMembers.PostLogoutRedirectUris] = new JsonArray(RegisteredPostLogoutUri),
            [RegistrationMembers.FrontChannelLogoutUri] = FrontChannelLogoutUri.OriginalString,
        });

        return registered[RegistrationResponseMembers.ClientId]!.GetValue<string>();
    }

    // An HTTP header carries ASCII only, so the address goes out as RFC 3987 section 3.1 maps it to a URI.
    [Theory]
    [InlineData("https://client.example.com/\u00e9", "https://client.example.com/%C3%A9")]
    [InlineData("https://b\u00fccher.example/bye", "https://xn--bcher-kva.example/bye")]
    [InlineData("https://client.example.com", "https://client.example.com")]
    public async Task A_logout_returns_to_an_address_in_its_ascii_form(string address, string expected)
    {
        // On its own host: the logout ends the session the other classes sign in with
        await using var host = CreateOwnHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterLogoutClientAsync(client, discovery, address);

        var response = await EndSessionConfirmedAsync(client, discovery, new Dictionary<string, string>
        {
            [EndSessionParameters.ClientId] = clientId,
            [EndSessionParameters.PostLogoutRedirectUri] = address,
        });

        Assert.Equal(expected, response.Headers.NonValidated["Location"].ToString());
    }

    private static async Task<string> RegisterLogoutClientAsync(
        HttpClient client, DiscoveryDocument discovery, string postLogoutRedirectUri = RegisteredPostLogoutUri)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.ClientName] = "end-session-rp",
            [RegistrationMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
            [RegistrationMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
            [RegistrationMembers.PostLogoutRedirectUris] = new JsonArray(postLogoutRedirectUri),
        });

        return registered[RegistrationResponseMembers.ClientId]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> EndSessionConfirmedAsync(
        HttpClient client, DiscoveryDocument discovery, Dictionary<string, string> queryParams)
    {
        var confirmation = await AskedForConfirmationAsync(client, discovery, queryParams);

        return await EndSessionAsync(client, discovery, new Dictionary<string, string>(queryParams)
        {
            [EndSessionParameters.Confirmation] = confirmation,
        });
    }

    private static async Task<string> AskedForConfirmationAsync(
        HttpClient client, DiscoveryDocument discovery, Dictionary<string, string> queryParams)
    {
        var asked = await EndSessionAsync(client, discovery, queryParams);
        var body = await ReadJsonAsync(asked);

        Assert.Equal(HttpStatusCode.BadRequest, asked.StatusCode);
        Assert.Equal(ErrorCodes.ConfirmationRequired, body[ErrorResponse.Parameters.Error]!.GetValue<string>());

        return body[ConfirmationRequiredResponse.Parameters.Confirmation]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> EndSessionAsync(
        HttpClient client, DiscoveryDocument discovery, Dictionary<string, string> queryParams)
    {
        Assert.NotNull(discovery.EndSessionEndpoint);
        var uri = QueryHelpers.BuildUri(discovery.EndSessionEndpoint, queryParams);
        return await client.GetAsync(uri, TestContext.Current.CancellationToken);
    }

    private static Uri AssertRedirectedTo(HttpResponseMessage response, string expectedTarget)
    {
        var location = response.Headers.Location;
        Assert.NotNull(location);
        Assert.Equal(expectedTarget, location.GetLeftPart(UriPartial.Path));
        return location;
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
}
