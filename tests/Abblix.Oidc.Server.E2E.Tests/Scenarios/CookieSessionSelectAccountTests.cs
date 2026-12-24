// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Web;
using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The session the library keeps in the authentication cookie answers <c>prompt=select_account</c> when the end user
/// signs it in on the page, and not when the server records another client on it.
/// </summary>
public class CookieSessionSelectAccountTests(TestFactory factory) : TestBase(factory)
{
    private const string SignInPath = "/e2e-sign-in";
    private const string AccountSelectionPath = "/select-account";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ThePageIsAnsweredByTheEndUser_NotByACodeForAnotherClient(bool picked)
    {
        var clock = new AdvancingClock();
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
            services.Replace(ServiceDescriptor.Scoped<IAuthSessionService, AuthenticationSchemeAdapter>());
            services.AddSingleton<IStartupFilter, SignInPage>();
        }));
        var browser = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var endpoint = (await FetchDiscoveryAsync(browser)).AuthorizationEndpoint;

        await SignInAsync(browser);
        clock.Advance(TimeSpan.FromMinutes(1));

        var page = await RedirectOf(browser, endpoint, Request(TestConstants.ConfidentialClientId, Prompts.SelectAccount));
        Assert.Equal(AccountSelectionPath, PathOf(page));
        clock.Advance(TimeSpan.FromMinutes(1));

        var other = await RedirectOf(browser, endpoint, Request(TestConstants.UnrestrictedClientId, prompt: null));
        Assert.True(QueryOf(other)[ResponseParameters.Code] is not null, $"The other client was sent to {other}");
        clock.Advance(TimeSpan.FromMinutes(1));

        if (picked)
            await SignInAsync(browser);

        var returned = await RedirectOf(browser, endpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.RequestUri] = QueryOf(page)[AuthorizationRequest.Parameters.RequestUri]!,
        });

        Assert.Equal(picked, QueryOf(returned)[ResponseParameters.Code] is not null);
        Assert.Equal(!picked, PathOf(returned) == AccountSelectionPath);
    }

    private static Dictionary<string, string> Request(string clientId, string? prompt)
    {
        var (_, challenge) = GeneratePkcePair();
        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
        if (prompt is not null)
            parameters[AuthorizationRequest.Parameters.Prompt] = prompt;

        return parameters;
    }

    private static async Task SignInAsync(HttpClient browser)
        => (await browser.GetAsync(SignInPath, TestContext.Current.CancellationToken)).EnsureSuccessStatusCode();

    private static async Task<Uri> RedirectOf(HttpClient browser, Uri endpoint, Dictionary<string, string> parameters)
    {
        var response = await browser.GetAsync(
            QueryHelpers.BuildUri(endpoint, parameters), TestContext.Current.CancellationToken);
        Assert.True(
            response.Headers.Location is not null,
            $"{(int)response.StatusCode}: {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}");

        return new Uri(TestServerAddress.BaseAddress, response.Headers.Location);
    }

    private static string PathOf(Uri location) => location.AbsolutePath;

    private static System.Collections.Specialized.NameValueCollection QueryOf(Uri location)
        => HttpUtility.ParseQueryString(location.Query);

    private sealed class AdvancingClock : TimeProvider
    {
        private TimeSpan _ahead;

        public void Advance(TimeSpan by) => _ahead += by;

        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + _ahead;
    }

    // Signs the same session in on every visit, as a page does when the end user picks the account already signed in.
    private sealed class SignInPage : IStartupFilter
    {
        private static readonly DateTimeOffset AuthenticatedAt = TimeProvider.System.GetUtcNow().AddHours(-1);

        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            // Not Map, which moves the path base and with it the path the cookie is sent to
            app.Use((context, proceed) => context.Request.Path == SignInPath
                ? SignInTheHeldSessionAsync(context)
                : proceed(context));
            next(app);
        };

        private static async Task SignInTheHeldSessionAsync(HttpContext context)
        {
            var sessions = context.RequestServices.GetRequiredService<IAuthSessionService>();
            await sessions.SignInAsync(
                await sessions.AuthenticateAsync() ??
                new AuthSession("subject", "session", AuthenticatedAt, "local"));
        }
    }
}
