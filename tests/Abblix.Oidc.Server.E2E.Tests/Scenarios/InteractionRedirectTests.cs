// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 3.1.2.1 and prompt=create: the request is stored and only its
// request_uri handle travels, so each case checks both the destination and the handle.
public class InteractionRedirectTests(TestFactory factory) : TestBase(factory)
{
    private const string LoginPath = "/login";
    private const string ConsentPath = "/consent";
    private const string AccountSelectionPath = "/select-account";
    private const string RegistrationPath = "/register";

    // PKCE included because the client requires it: without it the request is refused by validation and the
    // endpoint answers the client's redirect_uri with an error, never reaching the interaction branch at all.
    private static Dictionary<string, string> AuthorizeParameters(string prompt, string state, string challenge)
        => new()
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = state,
            [AuthorizationRequest.Parameters.Prompt] = prompt,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };

    private static void AssertCarriesTheStoredRequest(Uri location)
    {
        var handle = QueryOf(location)[AuthorizationRequest.Parameters.RequestUri];

        Assert.False(
            string.IsNullOrEmpty(handle),
            $"the interaction redirect carried no {AuthorizationRequest.Parameters.RequestUri}: {location}");
    }

    // The Location may be relative, which Uri.Query refuses.
    private static System.Collections.Specialized.NameValueCollection QueryOf(Uri location)
        => System.Web.HttpUtility.ParseQueryString(
            location.IsAbsoluteUri ? location.Query : location.OriginalString.Split('?').ElementAtOrDefault(1) ?? "");

    private static string PathOf(Uri location)
        => location.IsAbsoluteUri
            ? location.AbsolutePath
            : location.OriginalString.Split('?')[0];

    private static async Task<Uri> InteractionRedirectAsync(
        HttpClient client, DiscoveryDocument discovery, string prompt, string state)
    {
        var (_, challenge) = GeneratePkcePair();
        var uri = QueryHelpers.BuildUri(
            discovery.AuthorizationEndpoint, AuthorizeParameters(prompt, state, challenge));

        var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"/authorize answered {(int)response.StatusCode} for prompt={prompt}, expected a redirect to the " +
            "interaction page. Body: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        return response.Headers.Location
            ?? throw new InvalidOperationException("/authorize redirected without a Location header");
    }

    [Fact]
    public async Task Prompt_login_sends_the_user_to_the_login_page_with_the_request()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var state = Guid.NewGuid().ToString("N");

        var location = await InteractionRedirectAsync(client, discovery, Prompts.Login, state);

        Assert.Equal(LoginPath, PathOf(location));
        AssertCarriesTheStoredRequest(location);
    }

    [Fact]
    public async Task Prompt_select_account_sends_the_user_to_the_account_chooser()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var state = Guid.NewGuid().ToString("N");

        var location = await InteractionRedirectAsync(client, discovery, Prompts.SelectAccount, state);

        Assert.Equal(AccountSelectionPath, PathOf(location));
        AssertCarriesTheStoredRequest(location);
    }

    [Fact]
    public async Task Prompt_create_sends_the_user_to_registration_carrying_the_prompt()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var state = Guid.NewGuid().ToString("N");

        var location = await InteractionRedirectAsync(client, discovery, Prompts.Create, state);

        Assert.Equal(RegistrationPath, PathOf(location));
        AssertCarriesTheStoredRequest(location);
    }

    // No prompt value forces a pending consent and the test host grants everything, so this host replaces
    // the provider with one that withholds it.
    [Fact]
    public async Task A_pending_consent_sends_the_user_to_the_consent_page()
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Replace(ServiceDescriptor.Scoped<IUserConsentsProvider, WithholdingConsentsProvider>())));

        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var location = await InteractionRedirectAsync(
            client, discovery, Prompts.Consent, Guid.NewGuid().ToString("N"));

        Assert.Equal(ConsentPath, PathOf(location));
        AssertCarriesTheStoredRequest(location);
    }

    private sealed class WithholdingConsentsProvider : IUserConsentsProvider
    {
        public Task<UserConsents> GetUserConsentsAsync(
            Abblix.Oidc.Server.Features.MultiTenancy.TenantDefinition tenant, ValidAuthorizationRequest request, AuthSession authSession)
            => Task.FromResult(new UserConsents
            {
                Granted = new ConsentDefinition([], []),
                Pending = new ConsentDefinition(
                    (request.Model.Scope ?? []).Select(scope => new ScopeDefinition(scope)).ToArray(),
                    []),
            });
    }
}
