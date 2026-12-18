// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 3.1: "Parameters sent without a value MUST be treated as if they were omitted from the request".
public partial class PromptReturnTripTests
{
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Claims)]
    [InlineData(AuthorizationRequest.Parameters.MaxAge)]
    public async Task EmptyTypedParameter_InTheQuery_IsTakenAsAbsent(string name)
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var query = AuthorizeParameters(Prompts.Login);
        query[name] = string.Empty;

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query));

        Assert.Equal(LoginPath, PathOf(sentTo));
    }

    // Unlike an empty value, whitespace alone or an unreadable value is invalid_request (RFC 6749 section 4.1.2.1).
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Claims, " ")]
    [InlineData(AuthorizationRequest.Parameters.Claims, "{not json")]
    [InlineData(AuthorizationRequest.Parameters.MaxAge, " ")]
    [InlineData(AuthorizationRequest.Parameters.MaxAge, "abc")]
    [InlineData(AuthorizationRequest.Parameters.MaxAge, "-1")]
    [InlineData(AuthorizationRequest.Parameters.MaxAge, "922337203686")]
    [InlineData(AuthorizationRequest.Parameters.UiLocales, "!")]
    [InlineData(AuthorizationRequest.Parameters.Resource, "https://exa mple.com/x")]
    [InlineData(AuthorizationRequest.Parameters.RedirectUri, "https://[")]
    [InlineData(AuthorizationRequest.Parameters.RequestUri, "https://[")]
    public async Task InvalidTypedParameter_InTheQuery_IsRefused(string name, string value)
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var query = AuthorizeParameters(Prompts.Login);
        query[name] = value;

        await AssertInvalidRequestAsync(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query));
    }

    // RFC 6749 section 3.1 forbids sending a parameter more than once; section 4.1.2.1 answers it invalid_request.
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.ResponseMode, ResponseModes.Query, ResponseModes.Fragment)]
    [InlineData(AuthorizationRequest.Parameters.State, "first", "second")]
    [InlineData(AuthorizationRequest.Parameters.Nonce, "first", "second")]
    [InlineData(AuthorizationRequest.Parameters.Scope, Scopes.OpenId, Scopes.Profile)]
    [InlineData(AuthorizationRequest.Parameters.MaxAge, "10", "20")]
    [InlineData(AuthorizationRequest.Parameters.Claims, "{}", "{}")]
    [InlineData(AuthorizationRequest.Parameters.UiLocales, "en-US", "fr-FR")]
    public async Task SingleValuedParameter_SentTwice_IsRefused(string name, string first, string second)
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var query = AuthorizeParameters(Prompts.Login);
        query.Remove(name);
        var uri = new Uri(QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query) +
                          $"&{name}={Uri.EscapeDataString(first)}&{name}={Uri.EscapeDataString(second)}");

        using var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task SingleValuedParameter_InTheQueryAndTheForm_IsRefused()
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var form = AuthorizeParameters(Prompts.Login);
        var query = new Dictionary<string, string> { [AuthorizationRequest.Parameters.State] = "second" };

        using var response = await client.PostAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query),
            new FormUrlEncodedContent(form),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // RFC 8707 lets resource repeat.
    [Fact]
    public async Task Resource_SentTwice_IsTaken()
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var once = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Login))
                   + $"&{AuthorizationRequest.Parameters.Resource}={Uri.EscapeDataString(TestConstants.ApiResource)}";

        var sentTo = await RedirectOf(client, new Uri(
            once + $"&{AuthorizationRequest.Parameters.Resource}={Uri.EscapeDataString(TestConstants.ApiResource)}"));

        Assert.Equal(PathOf(await RedirectOf(client, new Uri(once))), PathOf(sentTo));
    }

    [Theory]
    [InlineData("")]
    [InlineData(TestConstants.ApiResource)]
    public async Task BlankResourceEntry_IsTakenAsAbsent(string resource)
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var withoutBlank = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, AuthorizeParameters(Prompts.Login))
                           + (resource.Length > 0 ? $"&{AuthorizationRequest.Parameters.Resource}={Uri.EscapeDataString(resource)}" : "");

        var expected = await RedirectOf(client, new Uri(withoutBlank));
        var withBlank = await RedirectOf(
            client, new Uri(withoutBlank + $"&{AuthorizationRequest.Parameters.Resource}=%20"));

        Assert.Equal(PathOf(expected), PathOf(withBlank));
        Assert.Equal(QueryValue(expected, ResponseParameters.Error), QueryValue(withBlank, ResponseParameters.Error));
    }
}
