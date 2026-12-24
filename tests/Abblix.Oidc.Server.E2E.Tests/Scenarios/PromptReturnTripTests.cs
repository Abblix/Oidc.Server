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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// The login page sends the browser back with the request_uri, and a session opened since then answers
// prompt=login or prompt=create, so the request ends in a code rather than on the page again.
public partial class PromptReturnTripTests(TestFactory factory) : TestBase(factory)
{
    private const string LoginPath = "/login";
    private const string RegistrationPath = "/register";
    private const string AccountSelectionPath = "/select-account";
    private const string ConsentPath = "/consent";
    private const string State = "state";

    private static readonly IServiceProvider JwtServices = BuildJwtServices();

    private static IServiceProvider BuildJwtServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    // Moments are compared to the second, so each answer is given a second after what came before it.
    private static DateTimeOffset Later(FakeTimeProvider clock)
    {
        clock.Advance(TimeSpan.FromSeconds(1));
        return clock.GetUtcNow();
    }

    // A clock past the middle of a second, so a host rounding what it writes writes the next one.
    private static FakeTimeProvider ClockPastMidSecond() => new(
        DateTimeOffset.FromUnixTimeSeconds(TimeProvider.System.GetUtcNow().ToUnixTimeSeconds()).AddMilliseconds(600));

    private static DateTimeOffset RoundedToTheSecond(DateTimeOffset moment)
        => DateTimeOffset.FromUnixTimeSeconds(moment.AddMilliseconds(500).ToUnixTimeSeconds());

    private sealed class SignedInEndUser(FakeTimeProvider clock) : IAuthSessionService
    {
        public DateTimeOffset AuthenticatedAt { get; private set; } = TimeProvider.System.GetUtcNow().AddHours(-1);

        public DateTimeOffset? SignedInAt { get; private set; }

        public bool HasSession { get; set; } = true;

        public string Subject { get; set; } = "subject";

        public string? Level { get; set; }

        public Action WhenRead { get; init; } = () => { };

        private AuthSession Session => new(Subject, "session", AuthenticatedAt, "local")
        {
            SignedInAt = SignedInAt,
            AuthContextClassRef = Level,
        };

        public async IAsyncEnumerable<AuthSession> GetAvailableAuthSessions()
        {
            WhenRead();
            if (HasSession)
                yield return Session;

            await Task.CompletedTask;
        }

        public Task<AuthSession?> AuthenticateAsync() => Task.FromResult(HasSession ? Session : null);

        public Task SignInAsync(AuthSession authSession) => Task.CompletedTask;

        public Task SignOutAsync() => Task.CompletedTask;

        public void SignInAgain()
        {
            HasSession = true;
            AuthenticatedAt = Later(clock);
            SignedInAt = AuthenticatedAt;
        }

        // A login page may bring in a session from elsewhere: signed in now, authenticated before.
        public void SignInWithoutAuthenticating(string subject)
        {
            Subject = subject;
            SignedInAt = Later(clock);
            AuthenticatedAt = SignedInAt.Value.AddHours(-1);
        }

        // Picking a session signs it in again without authenticating: AuthenticatedAt stays.
        public void PickAgain() => SignedInAt = Later(clock);
    }

    private sealed class RecordedConsents(FakeTimeProvider clock) : IUserConsentsProvider
    {
        public DateTimeOffset? GivenAt { get; private set; }

        public bool RoundsToTheSecond { get; set; }

        private bool _refused;

        public Task<UserConsents> GetUserConsentsAsync(ValidAuthorizationRequest request, AuthSession authSession)
            => Task.FromResult(new UserConsents
            {
                Granted = _refused ? new ConsentDefinition([], []) : new ConsentDefinition(request.Scope, request.Resources),
                GivenAt = GivenAt,
            });

        public void Give() => GivenAt = Later(clock);

        public void GiveWithoutDelay()
            => GivenAt = RoundsToTheSecond ? RoundedToTheSecond(clock.GetUtcNow()) : clock.GetUtcNow();

        // A host records a refusal as an answer that grants nothing.
        public void Refuse()
        {
            _refused = true;
            Give();
        }
    }

    private (HttpClient Client, SignedInEndUser EndUser, IDisposable Host) Start(
        Action<IServiceCollection>? configure = null)
    {
        var (client, endUser, _, host) = StartWithConsents(configure);
        return (client, endUser, host);
    }

    // Replaces the host's providers. The decorator is the one the server puts around a provider registered before it.
    private (HttpClient Client, SignedInEndUser EndUser, RecordedConsents Consents, IDisposable Host) StartWithConsents(
        Action<IServiceCollection>? configure = null)
    {
        var clock = ClockPastMidSecond();
        var seconds = new SecondsPassing(clock);
        var endUser = new SignedInEndUser(clock) { WhenRead = seconds.SessionsRead };
        var consents = new RecordedConsents(clock);
        var (client, host) = StartOn(clock, seconds, endUser, consents, configure);
        return (client, endUser, consents, host);
    }

    private (HttpClient Client, IDisposable Host) StartOn(
        FakeTimeProvider clock, SecondsPassing seconds, IAuthSessionService sessions, IUserConsentsProvider consents,
        Action<IServiceCollection>? configure = null)
    {
        var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
            services.Replace(ServiceDescriptor.Singleton(sessions));
            services.Replace(ServiceDescriptor.Singleton<IUserConsentsProvider>(new PromptConsentDecorator(consents)));
            configure?.Invoke(services);
        }));
        var client = host.CreateDefaultClient(TestServerAddress.BaseAddress, new CookieContainerHandler(), seconds);
        return (client, host);
    }

    private static async Task<Uri> RedirectOf(HttpClient client, Uri uri)
    {
        var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"{(int)response.StatusCode}: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        return response.Headers.Location
            ?? throw new InvalidOperationException("The endpoint redirected without a Location header");
    }

    private static string PathOf(Uri location)
        => location.IsAbsoluteUri ? location.AbsolutePath : location.OriginalString.Split('?')[0];

    private static string? QueryValue(Uri location, string name)
        => System.Web.HttpUtility.ParseQueryString(
            location.IsAbsoluteUri ? location.Query : location.OriginalString.Split('?').ElementAtOrDefault(1) ?? "")
            [name];

    private static Uri Authorize(DiscoveryDocument discovery, string clientId, string requestUri)
        => QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.RequestUri] = requestUri,
        });

    private static Dictionary<string, string> AuthorizeParameters(string prompt) => AuthorizeParameters(prompt, out _);

    private static Dictionary<string, string> AuthorizeParameters(string prompt, out string verifier)
    {
        (verifier, var challenge) = GeneratePkcePair();
        return new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = State,
            [AuthorizationRequest.Parameters.Prompt] = prompt,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
    }

    private static Task<Uri> ReturnFromPage(HttpClient client, DiscoveryDocument discovery, string clientId, Uri page)
        => RedirectOf(
            client,
            Authorize(discovery, clientId, QueryValue(page, AuthorizationRequest.Parameters.RequestUri)!));

    private static async Task<long> AuthTimeOfCodeAsync(
        HttpClient client, DiscoveryDocument discovery, Uri location, string verifier)
    {
        var idToken = DecodeJwtPayload(await IdTokenOfCodeAsync(client, discovery, location, verifier));
        return idToken[IanaClaimTypes.AuthTime]!.GetValue<long>();
    }

    private static async Task<string> IdTokenOfCodeAsync(
        HttpClient client, DiscoveryDocument discovery, Uri location, string verifier)
    {
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = QueryValue(location, ResponseParameters.Code)!,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        return tokens["id_token"]!.GetValue<string>();
    }

    // Unless told to answer at once, the end user first returns without answering and must reach the same page again.
    private static Task<Uri> WalkPagesAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        Uri sentTo,
        params (string Page, Action Answer)[] pages)
        => WalkPagesAsync(client, discovery, TestConstants.ConfidentialClientId, sentTo, true, pages);

    private static async Task<Uri> WalkPagesAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        Uri sentTo,
        bool returnWithoutAnswerFirst,
        params (string Page, Action Answer)[] pages)
    {
        foreach (var (page, answer) in pages)
        {
            Assert.Equal(page, PathOf(sentTo));
            if (returnWithoutAnswerFirst)
            {
                sentTo = await ReturnFromPage(client, discovery, clientId, sentTo);
                Assert.Equal(page, PathOf(sentTo));
            }

            answer();
            sentTo = await ReturnFromPage(client, discovery, clientId, sentTo);
        }

        AssertCode(sentTo);
        return sentTo;
    }

    private static void AssertCode(Uri location)
        => Assert.False(
            string.IsNullOrEmpty(QueryValue(location, ResponseParameters.Code)),
            $"the request went to {location} rather than back to the client with a code");

    public enum RequestTransport
    {
        Query,
        Pushed,
        RequestObject,
        PushedRequestObject,
    }

    private static readonly (string Prompt, string[] Pages)[] PromptWalks =
    [
        (Prompts.None, []),
        (Prompts.Login, [LoginPath]),
        (Prompts.Consent, [ConsentPath]),
        (Prompts.SelectAccount, [AccountSelectionPath]),
        (Prompts.Create, [RegistrationPath]),
    ];

    // Half the rows return once without answering, alternating over walks and transports so each transport meets both.
    public static TheoryData<string, string[], RequestTransport, bool> PromptWalksByTransport()
    {
        var data = new TheoryData<string, string[], RequestTransport, bool>();
        var transports = Enum.GetValues<RequestTransport>();
        for (var walk = 0; walk < PromptWalks.Length; walk++)
        {
            for (var way = 0; way < transports.Length; way++)
                data.Add(PromptWalks[walk].Prompt, PromptWalks[walk].Pages, transports[way], (walk + way) % 2 == 0);
        }

        return data;
    }

    public static TheoryData<RequestTransport> Transports() => new(Enum.GetValues<RequestTransport>());

    private static async Task<(string ClientId, Uri SentTo)> SendAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string prompt,
        RequestTransport transport)
    {
        switch (transport)
        {
            case RequestTransport.Query:
                return (TestConstants.ConfidentialClientId, await RedirectOf(
                    client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(prompt))));

            case RequestTransport.Pushed:
            {
                var parameters = AuthorizeParameters(prompt);
                parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
                var pushed = await PushAuthorizationRequestAsync(client, discovery, parameters);
                return (TestConstants.ConfidentialClientId, await RedirectOf(client, Authorize(
                    discovery,
                    TestConstants.ConfidentialClientId,
                    pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>())));
            }

            case RequestTransport.RequestObject:
            {
                var (clientId, clientSecret, requestObject) = await SignedRequestAsync(client, discovery, prompt);
                return (clientId, await RedirectOf(client, await FirstLegAsync(
                    client, discovery, clientId, clientSecret, requestObject, pushed: false)));
            }

            case RequestTransport.PushedRequestObject:
            {
                var (clientId, clientSecret, requestObject) = await SignedRequestAsync(client, discovery, prompt);
                return (clientId, await RedirectOf(client, await FirstLegAsync(
                    client, discovery, clientId, clientSecret, requestObject, pushed: true)));
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(transport), transport, null);
        }
    }

    private static Action AnswerOn(string page, SignedInEndUser endUser, RecordedConsents consents) => page switch
    {
        LoginPath or RegistrationPath => endUser.SignInAgain,
        AccountSelectionPath => endUser.PickAgain,
        ConsentPath => consents.Give,
        _ => throw new ArgumentOutOfRangeException(nameof(page), page, null),
    };

    [Theory]
    [MemberData(nameof(PromptWalksByTransport))]
    public async Task Prompt_WalksItsPagesInOrder(
        string prompt,
        string[] pages,
        RequestTransport transport,
        bool returnWithoutAnswerFirst)
    {
        var (client, endUser, consents, host) = StartWithConsents();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var (clientId, sentTo) = await SendAsync(client, discovery, prompt, transport);

        await WalkPagesAsync(
            client,
            discovery,
            clientId,
            sentTo,
            returnWithoutAnswerFirst,
            [.. pages.Select(page => (page, AnswerOn(page, endUser, consents)))]);
    }

    [Fact]
    public async Task PromptValuesSupported_ListsTheValuesTheEndpointTakes()
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = JsonNode.Parse(await client.GetStringAsync(
            "/.well-known/openid-configuration", TestContext.Current.CancellationToken))!;
        var listed = metadata[ConfigurationResponse.Parameters.PromptValuesSupported]!
            .AsArray()
            .Select(value => value!.GetValue<string>())
            .ToArray();

        Assert.Superset(
            new HashSet<string>([Prompts.None, Prompts.Login, Prompts.Consent, Prompts.SelectAccount, Prompts.Create]),
            new HashSet<string>(listed));
        foreach (var prompt in listed)
            await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(prompt)));
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task PromptConsent_RefusedOnThePage_ReturnsAccessDenied(RequestTransport transport)
    {
        var (client, _, consents, host) = StartWithConsents();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var (clientId, sentTo) = await SendAsync(client, discovery, Prompts.Consent, transport);
        Assert.Equal(ConsentPath, PathOf(sentTo));
        consents.Refuse();

        var location = await ReturnFromPage(client, discovery, clientId, sentTo);
        Assert.StartsWith(TestConstants.RedirectUri, location.OriginalString);
        Assert.Equal(ErrorCodes.AccessDenied, QueryValue(location, ResponseParameters.Error));
        Assert.Equal(State, QueryValue(location, ResponseParameters.State));
    }

    [Theory]
    [InlineData(Prompts.Login, LoginPath)]
    [InlineData(Prompts.Create, RegistrationPath)]
    public async Task Prompt_ReturningAfterSignIn_IssuesCode(string prompt, string page)
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(prompt)));
        Assert.Equal(page, PathOf(sentTo));
        endUser.SignInAgain();

        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo));
    }

    [Fact]
    public async Task PromptSelectAccount_PickingTheLiveSession_IssuesCode()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.SelectAccount)));
        Assert.Equal(AccountSelectionPath, PathOf(sentTo));
        endUser.PickAgain();

        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo));
    }

    // Without a session the end user still goes to account selection, where they reach one they are not signed in to.
    [Fact]
    public async Task PromptSelectAccount_WithoutASession_SendsToSelectionThenIssuesCode()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        endUser.HasSession = false;
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.SelectAccount)));
        Assert.Equal(AccountSelectionPath, PathOf(sentTo));
        endUser.SignInAgain();

        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PromptSelectAccount_WithoutASelectionPage_IsAnsweredOnTheLoginPage(bool hasSession)
    {
        var (client, endUser, host) = Start(services => services.PostConfigure<OidcOptions>(
            options => options.AccountSelectionUri = null));
        using var _ = host;
        endUser.HasSession = hasSession;
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.SelectAccount)));
        Assert.Equal(LoginPath, PathOf(sentTo));
        endUser.SignInAgain();

        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo));
    }

    // Consent already granted does not answer prompt=consent.
    [Fact]
    public async Task PromptConsent_GivingConsentOnThePage_IssuesCode()
    {
        var (client, _, consents, host) = StartWithConsents();
        using var _ = host;
        consents.Give();
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Consent)));
        Assert.Equal(ConsentPath, PathOf(sentTo));
        consents.Give();

        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo));
    }

    [Fact]
    public async Task PromptConsent_ConsentGivenBeforeThePage_DoesNotAnswerIt()
    {
        var (client, _, consents, host) = StartWithConsents();
        using var _ = host;
        consents.Give();
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Consent)));

        Assert.Equal(
            ConsentPath,
            PathOf(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo)));
    }

    [Fact]
    public async Task PromptLogin_IssuesAnIdTokenWithTheNewAuthenticationTime()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Login, out var verifier)));
        var code = await WalkPagesAsync(client, discovery, sentTo, (LoginPath, endUser.SignInAgain));

        Assert.Equal(
            endUser.AuthenticatedAt.ToUnixTimeSeconds(),
            await AuthTimeOfCodeAsync(client, discovery, code, verifier));
    }

    // OpenID Connect Core 1.0 section 3.1.2.1: max_age=0 is equivalent to prompt=login, older than any session by the
    // return, so the session authenticated on the page has to answer it.
    [Fact]
    public async Task MaxAge_ReturningAfterSignIn_IssuesAnIdTokenWithTheNewAuthenticationTime()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = AuthorizeParameters(Prompts.Login, out var verifier);
        parameters.Remove(AuthorizationRequest.Parameters.Prompt);
        parameters[AuthorizationRequest.Parameters.MaxAge] = "0";

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters));
        var code = await WalkPagesAsync(client, discovery, sentTo, (LoginPath, endUser.SignInAgain));

        Assert.Equal(
            endUser.AuthenticatedAt.ToUnixTimeSeconds(),
            await AuthTimeOfCodeAsync(client, discovery, code, verifier));
    }

    [Fact]
    public async Task PromptSelectAccount_KeepsTheSessionsAuthenticationTime()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var authenticatedAt = endUser.AuthenticatedAt;

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.SelectAccount, out var verifier)));
        var code = await WalkPagesAsync(client, discovery, sentTo, (AccountSelectionPath, endUser.PickAgain));

        Assert.Equal(authenticatedAt.ToUnixTimeSeconds(), await AuthTimeOfCodeAsync(client, discovery, code, verifier));
    }

    [Fact]
    public async Task PromptLogin_WithoutASession_LogsInOnceThenIssuesCode()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        endUser.HasSession = false;
        var discovery = await FetchDiscoveryAsync(client);

        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Login)));

        await WalkPagesAsync(client, discovery, sentTo, (LoginPath, endUser.SignInAgain));
    }

    [Fact]
    public async Task PromptLogin_RequestUriComeBackWith_IsRefusedOnceRequestMovedOn()
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(
            client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Login)));
        await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo);

        var again = await client.GetAsync(
            Authorize(
                discovery,
                TestConstants.ConfidentialClientId,
                QueryValue(sentTo, AuthorizationRequest.Parameters.RequestUri)!),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
    }

    // RFC 9126 section 7.3: a pushed request_uri is used once.
    [Fact]
    public async Task PushedRequestObject_AfterCodeIsIssued_IsRefused()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        endUser.SignInAgain();
        var discovery = await FetchDiscoveryAsync(client);
        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(client, discovery, prompt: null);
        var pushed = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
            [AuthorizationRequest.Parameters.Request] = requestObject,
        });
        var requestUri = pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>();
        AssertCode(await RedirectOf(client, Authorize(discovery, clientId, requestUri)));

        var replay = await client.GetAsync(
            Authorize(discovery, clientId, requestUri), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    // RFC 9126 section 7.3: the pushed request_uri stays usable on the login page and is refused once the code is
    // issued, although that code is issued on a request_uri of the login page's own.
    [Fact]
    public async Task PushedRequest_ThroughLoginPage_IsUsableUntilCodeAndRefusedAfter()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = AuthorizeParameters(Prompts.Login);
        parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        var pushed = await PushAuthorizationRequestAsync(client, discovery, parameters);
        var pushedUri = Authorize(
            discovery,
            TestConstants.ConfidentialClientId,
            pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>());

        var sentTo = await RedirectOf(client, pushedUri);
        Assert.Equal(LoginPath, PathOf(await RedirectOf(client, pushedUri)));
        endUser.SignInAgain();
        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo));

        var replay = await client.GetAsync(pushedUri, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    // A refresh of the login page makes a sibling request_uri, which ends with the flow.
    [Fact]
    public async Task PushedRequest_SiblingPageRequestUri_AfterCodeIsIssued_IsRefused()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var pushedUri = await PushedLoginRequestAsync(client, discovery);

        var first = await RedirectOf(client, pushedUri);
        var sibling = await RedirectOf(client, pushedUri);
        endUser.SignInAgain();
        AssertCode(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, first));

        var replay = await client.GetAsync(
            Authorize(
                discovery,
                TestConstants.ConfidentialClientId,
                QueryValue(sibling, AuthorizationRequest.Parameters.RequestUri)!),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    // A refresh or the back button presents the pushed request_uri again.
    [Fact]
    public async Task PushedRequest_AfterReturnWithoutSigningIn_IsStillUsable()
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var pushedUri = await PushedLoginRequestAsync(client, discovery);

        var sentTo = await RedirectOf(client, pushedUri);
        Assert.Equal(
            LoginPath,
            PathOf(await ReturnFromPage(client, discovery, TestConstants.ConfidentialClientId, sentTo)));

        Assert.Equal(LoginPath, PathOf(await RedirectOf(client, pushedUri)));
    }

    // A pushed request object is not applied again on fetch, which would drop the request_uri the flow began with.
    [Fact]
    public async Task PushedRequestObject_ThroughLoginPage_AfterCodeIsIssued_IsRefused()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(client, discovery, Prompts.Login);
        var pushedUri = await FirstLegAsync(client, discovery, clientId, clientSecret, requestObject, pushed: true);

        var sentTo = await RedirectOf(client, pushedUri);
        endUser.SignInAgain();
        AssertCode(await ReturnFromPage(client, discovery, clientId, sentTo));

        var replay = await client.GetAsync(pushedUri, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    private static async Task<Uri> PushedLoginRequestAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var parameters = AuthorizeParameters(Prompts.Login);
        parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        var pushed = await PushAuthorizationRequestAsync(client, discovery, parameters);
        return Authorize(
            discovery,
            TestConstants.ConfidentialClientId,
            pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>());
    }

    [Fact]
    public async Task PromptLogin_ClaimingPromptedInQuery_IsSentToLogin()
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = AuthorizeParameters(Prompts.Login);
        // A session authenticated an hour ago would answer a login page shown in 2000, in each shape a binder reads a
        // dictionary entry from
        const string longAgo = "2000-01-01T00:00:00Z";
        parameters[$"{nameof(AuthorizationRequest.Prompted)}[{Prompts.Login}]"] = longAgo;
        parameters[$"prompted[{Prompts.Login}]"] = longAgo;
        parameters[$"{nameof(AuthorizationRequest.Prompted)}.{Prompts.Login}"] = longAgo;
        parameters["prompted_at"] = longAgo;

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters));

        Assert.Equal(LoginPath, PathOf(sentTo));
    }

    private static async Task<Uri> FirstLegAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        string clientSecret,
        string requestObject,
        bool pushed)
    {
        if (!pushed)
        {
            return QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = clientId,
                [AuthorizationRequest.Parameters.Request] = requestObject,
            });
        }

        var response = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
            [AuthorizationRequest.Parameters.Request] = requestObject,
        });
        return Authorize(discovery, clientId, response[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>());
    }

    private static async Task<(string ClientId, string ClientSecret, string RequestObject)> SignedRequestAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string? prompt,
        IReadOnlyDictionary<string, string>? overrides = null,
        bool pkceRequired = true,
        string[]? requestUris = null)
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var publicKey = new RsaJsonWebKey
        {
            Algorithm = key.Algorithm,
            Usage = key.Usage,
            KeyId = key.KeyId,
            Exponent = key.Exponent,
            Modulus = key.Modulus,
        };
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
            [RegistrationMembers.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(new JsonWebKeySet([publicKey])),
            [RegistrationMembers.PkceRequired] = pkceRequired,
            [RegistrationMembers.RequestUris] = requestUris is null ? null : new JsonArray([.. requestUris.Select(uri => (JsonNode)uri)]),
        });
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        var clientSecret = registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>();

        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, KeyId = key.KeyId },
            Payload =
            {
                Issuer = clientId,
                Audiences = [discovery.Issuer.OriginalString],
                IssuedAt = now,
                ExpiresAt = now.AddMinutes(5),
            },
        };
        foreach (var (name, value) in AuthorizeParameters(prompt ?? Prompts.Login))
            token.Payload.Json[name] = value;

        foreach (var (name, value) in overrides ?? new Dictionary<string, string>())
            token.Payload.Json[name] = value;

        token.Payload.Json[AuthorizationRequest.Parameters.ClientId] = clientId;
        if (prompt is null)
            token.Payload.Json.Remove(AuthorizationRequest.Parameters.Prompt);

        var requestObject = await JwtServices.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
        return (clientId, clientSecret, requestObject);
    }
}
