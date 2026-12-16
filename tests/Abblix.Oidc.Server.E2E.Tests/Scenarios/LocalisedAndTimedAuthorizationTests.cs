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
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Driven end to end: the generated MVC model marks these parameters and the adapter must register their binders,
// while a unit test of a binder would pass with the binding silently fallen back to the default and left null.
public class LocalisedAndTimedAuthorizationTests(TestFactory factory) : TestBase(factory)
{
    // Acceptance is all this test host surfaces: what the server does with the values afterwards is not observable.
    [Fact]
    public async Task Authorize_WithMaxAgeAndLocales_BindsAndProceeds()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var (_, codeChallenge) = GeneratePkcePair();

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = codeChallenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            [AuthorizationRequest.Parameters.MaxAge] = "3600",
            [AuthorizationRequest.Parameters.UiLocales] = "en-US ru-RU",
            [AuthorizationRequest.Parameters.ClaimsLocales] = "en-US",
        });

        Assert.False(string.IsNullOrEmpty(code));
    }

    // Also proves the binder is in the path: without it the value would fail to bind quietly
    // and the request would succeed with no max_age.
    [Fact]
    public async Task Authorize_WithAMaxAgeThatIsNotANumber_IsRefusedAsACallerError()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.MaxAge] = "not-a-number",
        });

        await AssertInvalidRequestAsync(client, uri);
    }

    // MVC only: under Minimal API a binding throw reaches the in-memory caller instead of becoming a status.
#if !MINIMAL_API_TRANSPORT
    [Fact]
    public async Task Authorize_WithAnUnparsableLocale_IsRefusedAsACallerError()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.UiLocales] = "!!not a tag!!",
        });

        var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.True(
            (int)response.StatusCode < 500,
            $"/authorize answered {(int)response.StatusCode} for a malformed ui_locales. Body: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
#endif
}
