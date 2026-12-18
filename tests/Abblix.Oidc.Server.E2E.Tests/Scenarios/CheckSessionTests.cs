// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Mime;
using System.Text.RegularExpressions;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Microsoft.Net.Http.Headers;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class CheckSessionTests(TestFactory factory) : TestBase(factory)
{
    // Any frame-ancestors restriction is rejected, not only the library's deny-everything value.
    private const string FrameAncestorsDirective = "frame-ancestors";

    // Both patterns are linear, so this is never reached; it only bounds a pattern run on outside input.
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);

    private static readonly Regex CspNoncePattern =
        new("'nonce-(?<value>[^']+)'", RegexOptions.Compiled, MatchTimeout);

    private static readonly Regex ScriptNoncePattern =
        new("<script nonce=\"(?<value>[^\"]+)\"", RegexOptions.Compiled, MatchTimeout);

    [Fact]
    public async Task The_check_session_iframe_is_published_in_discovery()
    {
        // A relying party learns the iframe URL only from discovery. An endpoint that is enabled but unadvertised
        // leaves every client with session monitoring turned off and no way to notice.
        var discovery = await FetchDiscoveryAsync(CreateClient());

        Assert.NotNull(discovery.CheckSessionIframe);
    }

    [Fact]
    public async Task The_check_session_iframe_is_served_as_html()
    {
        // Served as anything but HTML the document never renders, its script never runs
        // and the relying party's postMessage handshake gets no answer.
        var (response, _) = await FetchCheckSessionPageAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(MediaTypeNames.Text.Html, response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task The_check_session_iframe_reads_the_session_cookie_of_the_tenant_serving_it()
    {
        // Tenants sharing a host share its cookies, so each tenant's page watches a cookie named after it. A page
        // watching another name never sees the session the authorization response wrote, and reports it changed.
        var (_, body) = await FetchCheckSessionPageAsync();

        Assert.Contains(
            $"\"{new OidcOptions().CheckSessionCookie.Name}.{TestTenantSettings.TenantId}\"",
            body,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_check_session_iframe_is_not_forbidden_from_being_framed()
    {
        // This page exists to be framed by the relying party, so frame-ancestors or X-Frame-Options
        // here would break session monitoring for every client.
        var (response, _) = await FetchCheckSessionPageAsync();

        var policy = GetContentSecurityPolicy(response);
        Assert.DoesNotContain(FrameAncestorsDirective, policy, StringComparison.OrdinalIgnoreCase);
        Assert.False(response.Headers.Contains(HeaderNames.XFrameOptions));
    }

    [Fact]
    public async Task The_policy_nonce_matches_the_nonce_on_the_inline_script()
    {
        // The policy admits the inline script by nonce alone: a drifting value leaves an empty
        // frame answering nothing, with a 200 status.
        var (response, body) = await FetchCheckSessionPageAsync();

        var policyNonce = ExtractNonce(CspNoncePattern, GetContentSecurityPolicy(response), "Content-Security-Policy");
        var scriptNonce = ExtractNonce(ScriptNoncePattern, body, "inline script tag");

        Assert.Equal(policyNonce, scriptNonce);
    }

    [Fact]
    public async Task Each_request_gets_a_fresh_nonce_despite_the_response_being_cached()
    {
        // The formatted page is cached and shared by every request, yet the nonce is minted per request:
        // a cached nonce is a constant an attacker reads once and reuses.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var first = await ReadNoncePairAsync(client, discovery);
        var second = await ReadNoncePairAsync(client, discovery);

        Assert.NotEqual(first.PolicyNonce, second.PolicyNonce);

        // Each response must stay internally consistent, otherwise the second visitor gets a page whose script
        // the browser will not run.
        Assert.Equal(first.PolicyNonce, first.ScriptNonce);
        Assert.Equal(second.PolicyNonce, second.ScriptNonce);
    }

    private async Task<(HttpResponseMessage Response, string Body)> FetchCheckSessionPageAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        return await GetPageAsync(client, discovery);
    }

    private static async Task<(HttpResponseMessage Response, string Body)> GetPageAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        Assert.NotNull(discovery.CheckSessionIframe);
        var response = await client.GetAsync(discovery.CheckSessionIframe, TestContext.Current.CancellationToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response, body);
    }

    private static async Task<(string PolicyNonce, string ScriptNonce)> ReadNoncePairAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var (response, body) = await GetPageAsync(client, discovery);
        return (
            ExtractNonce(CspNoncePattern, GetContentSecurityPolicy(response), "Content-Security-Policy"),
            ExtractNonce(ScriptNoncePattern, body, "inline script tag"));
    }

    private static string GetContentSecurityPolicy(HttpResponseMessage response)
    {
        Assert.True(
            response.Headers.TryGetValues(HeaderNames.ContentSecurityPolicy, out var values),
            "The check session page was served without a Content-Security-Policy header.");
        return Assert.Single(values);
    }

    private static string ExtractNonce(Regex pattern, string source, string sourceName)
    {
        var match = pattern.Match(source);
        Assert.True(match.Success, $"No nonce found in the {sourceName}: {source}");
        return match.Groups["value"].Value;
    }
}
