// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class PromptReturnTripTests
{
    // Initiating User Registration 1.0 section 4.1: create asks for "the account creation experience rather than the
    // login experience". The page gave it, so what the new session lacks is left to the login page.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PromptCreate_WithoutTheRequiredLevel_GoesOnToLogin(bool byClientDefault)
    {
        const string level = "urn:example:loa:2";
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = AuthorizeParameters(Prompts.Create);
        if (byClientDefault)
        {
            var registered = await RegisterClientAsync(client, discovery, new JsonObject
            {
                [RegistrationMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
                [RegistrationMembers.DefaultAcrValues] = new JsonArray(level),
            });
            parameters[AuthorizationRequest.Parameters.ClientId] =
                registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        }
        else
        {
            parameters[AuthorizationRequest.Parameters.AcrValues] = level;
        }

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters));

        await WalkPagesAsync(
            client, discovery, parameters[AuthorizationRequest.Parameters.ClientId], sentTo, true,
            (RegistrationPath, endUser.SignInAgain),
            (LoginPath, endUser.SignInAgain),
            (LoginPath, () =>
            {
                endUser.Level = level;
                endUser.SignInAgain();
            }));
    }

    [Fact]
    public async Task PromptCreate_AnExistingAccountSignedInOnTheRegistrationPage_IssuesCode()
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Create)));

        await WalkPagesAsync(
            client, discovery, sentTo, (RegistrationPath, () => endUser.SignInWithoutAuthenticating("existing")));
    }

    // Another end user signing in on the consent page, without authenticating, is not one who asked to register.
    [Fact]
    public async Task PromptCreate_AnotherSessionSignedInOnTheConsentPage_IssuesCode()
    {
        var (client, endUser, consents, host) = StartWithConsents();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters($"{Prompts.Create} {Prompts.Consent}")));

        await WalkPagesAsync(
            client, discovery, TestConstants.ConfidentialClientId, sentTo, true,
            (RegistrationPath, endUser.SignInAgain),
            (ConsentPath, () =>
            {
                endUser.SignInWithoutAuthenticating("another");
                consents.Give();
            }));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PromptCreate_WithAHintNamingAnotherEndUser_GoesOnToLogin(bool loginPageAuthenticates)
    {
        var (client, endUser, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var hinted = endUser.Subject;
        var login = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Login, out var verifier)));
        var code = await WalkPagesAsync(client, discovery, login, (LoginPath, endUser.SignInAgain));
        var parameters = AuthorizeParameters(Prompts.Create);
        parameters[AuthorizationRequest.Parameters.IdTokenHint] =
            await IdTokenOfCodeAsync(client, discovery, code, verifier);

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters));

        // The session the hint came from may be as young as the page, so an unanswered return would count as answered
        await WalkPagesAsync(
            client, discovery, TestConstants.ConfidentialClientId, sentTo, false,
            (RegistrationPath, () =>
            {
                endUser.Subject = "created";
                endUser.SignInAgain();
            }),
            (LoginPath, endUser.SignInAgain),
            (LoginPath, () =>
            {
                if (loginPageAuthenticates)
                {
                    endUser.Subject = hinted;
                    endUser.SignInAgain();
                }
                else
                {
                    endUser.SignInWithoutAuthenticating(hinted);
                }
            }));
    }

    [Fact]
    public async Task PromptCreate_SignedOutOnTheConsentPage_GoesOnToLogin()
    {
        var (client, endUser, consents, host) = StartWithConsents();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters($"{Prompts.Create} {Prompts.Consent}")));

        await WalkPagesAsync(
            client, discovery, sentTo,
            (RegistrationPath, endUser.SignInAgain),
            (ConsentPath, () => endUser.HasSession = false),
            (LoginPath, endUser.SignInAgain),
            (ConsentPath, consents.Give));
    }

    [Fact]
    public async Task PromptCreate_SwitchingToAnotherHeldAccountOnTheConsentPage_IsAskedWhichOneOnce()
    {
        var (client, endUser, consents, host) = StartHoldingSessions();
        using var _ = host;
        endUser.SignIn("held", authenticate: true);
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint,
            AuthorizeParameters($"{Prompts.Create} {Prompts.SelectAccount} {Prompts.Consent}", out var verifier)));

        var code = await WalkPagesAsync(
            client, discovery, sentTo,
            (RegistrationPath, () => endUser.SignIn("created", authenticate: true)),
            (ConsentPath, () => endUser.SignIn("held", authenticate: false)),
            (AccountSelectionPath, () => endUser.SignIn("held", authenticate: false)),
            (ConsentPath, consents.Give));

        Assert.Equal("held", await SubjectOfCodeAsync(client, discovery, code, verifier));
    }

    [Fact]
    public async Task PromptCreateLogin_WithTwoAccountsCreated_AsksWhichOneRatherThanToLogIn()
    {
        var (client, endUser, _, host) = StartHoldingSessions();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint,
            AuthorizeParameters($"{Prompts.Create} {Prompts.Login}", out var verifier)));

        var code = await WalkPagesAsync(
            client, discovery, sentTo,
            (RegistrationPath, () =>
            {
                endUser.SignIn("first", authenticate: true);
                endUser.SignIn("second", authenticate: true);
            }),
            (AccountSelectionPath, () => endUser.SignIn("first", authenticate: false)));

        Assert.Equal("first", await SubjectOfCodeAsync(client, discovery, code, verifier));
    }

    [Fact]
    public async Task PromptCreate_ReturningFromTheLoginPageWithoutTheLevel_AsksWhetherAnEarlierAccountGoesOn()
    {
        const string level = "urn:example:loa:2";
        var (client, endUser, _, host) = StartHoldingSessions();
        using var _ = host;
        endUser.SignIn("held", authenticate: true, level);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = AuthorizeParameters(Prompts.Create, out var verifier);
        parameters[AuthorizationRequest.Parameters.AcrValues] = level;
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters));

        var code = await WalkPagesAsync(
            client, discovery, TestConstants.ConfidentialClientId, sentTo, returnWithoutAnswerFirst: false,
            (RegistrationPath, () => endUser.SignIn("created", authenticate: true)),
            (LoginPath, () => { }),
            (AccountSelectionPath, () => endUser.SignIn("held", authenticate: false)));

        Assert.Equal("held", await SubjectOfCodeAsync(client, discovery, code, verifier));
    }

    [Fact]
    public async Task PromptCreateConsent_TheNewAccountSignedOutOnTheConsentPage_AsksWhetherAnEarlierOneGoesOn()
    {
        var (client, endUser, consents, host) = StartHoldingSessions();
        using var _ = host;
        endUser.SignIn("held", authenticate: true);
        var discovery = await FetchDiscoveryAsync(client);
        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint,
            AuthorizeParameters($"{Prompts.Create} {Prompts.Consent}", out var verifier)));

        var code = await WalkPagesAsync(
            client, discovery, sentTo,
            (RegistrationPath, () => endUser.SignIn("created", authenticate: true)),
            (ConsentPath, () => endUser.SignOut("created")),
            (AccountSelectionPath, () => endUser.SignIn("held", authenticate: false)),
            (ConsentPath, consents.Give));

        Assert.Equal("held", await SubjectOfCodeAsync(client, discovery, code, verifier));
    }

    private static async Task<string> SubjectOfCodeAsync(
        HttpClient client, DiscoveryDocument discovery, Uri location, string verifier)
        => DecodeJwtPayload(await IdTokenOfCodeAsync(client, discovery, location, verifier))
            [IanaClaimTypes.Sub]!.GetValue<string>();

    // A host keeping every account signed in beside the others, as one offering an account selection does.
    private sealed class EndUserHoldingSessions(FakeTimeProvider clock) : IAuthSessionService
    {
        private readonly Dictionary<string, AuthSession> _sessions = [];

        public async IAsyncEnumerable<AuthSession> GetAvailableAuthSessions()
        {
            foreach (var session in _sessions.Values.ToArray())
                yield return session;

            await Task.CompletedTask;
        }

        public Task<AuthSession?> AuthenticateAsync()
            => Task.FromResult(_sessions.Values.MaxBy(session => session.SignedInAt));

        public Task<AuthSessionSignInResult> SignInAsync(AuthSession authSession)
            => Task.FromResult(new AuthSessionSignInResult(authSession, []));

        public Task SignOutAsync() => Task.CompletedTask;

        public void SignOut(string subject) => _sessions.Remove(subject);

        public void SignIn(string subject, bool authenticate, string? level = null)
        {
            // Moments are compared to the second, so every sign-in gets seconds of its own
            clock.Advance(TimeSpan.FromSeconds(2));
            var now = clock.GetUtcNow();
            var session = authenticate
                ? new AuthSession(subject, subject, now, "local") { AuthContextClassRef = level }
                : _sessions[subject];
            _sessions[subject] = session with { SignedInAt = now };
            clock.Advance(TimeSpan.FromSeconds(2));
        }
    }

    private (HttpClient Client, EndUserHoldingSessions EndUser, RecordedConsents Consents, IDisposable Host)
        StartHoldingSessions()
    {
        var clock = new FakeTimeProvider(TimeProvider.System.GetUtcNow());
        var endUser = new EndUserHoldingSessions(clock);
        var consents = new RecordedConsents(clock);
        var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
            services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(endUser));
            services.Replace(ServiceDescriptor.Singleton<IUserConsentsProvider>(consents));
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        return (client, endUser, consents, host);
    }
}
