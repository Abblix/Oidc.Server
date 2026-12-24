// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Mime;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.BackChannelLogout;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.MinimalApi;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SecurityEvents.E2E.Tests;

/// <summary>
/// The back-channel logout route as a provider meets it: a real host, a real POST, and the answer
/// OpenID Connect Back-Channel Logout 1.0 Section 2.8 prescribes.
/// </summary>
/// <remarks>
/// The validator is substituted, not mocked, and the sink records - the question here is whether
/// the mapping carries a request to the handler and the handler's verdict back out, which no
/// amount of testing the handler alone can answer.
/// </remarks>
public sealed class BackChannelLogoutEndpointTests : IAsyncLifetime
{
    private const string Route = "/backchannel-logout";
    private const string Issuer = "https://op.example.com";

    private readonly RecordingSink _sink = new();
    private WebApplication _host = null!;

    /// <summary>
    /// Accepts one token and refuses every other, so a case chooses its outcome by what it posts.
    /// </summary>
    private sealed class StubValidator : ILogoutTokenValidator
    {
        public const string Accepted = "accepted.logout.token";

        public Task<LogoutNotification> ValidateAsync(
            string logoutToken, CancellationToken cancellationToken = default)
            => logoutToken == Accepted
                ? Task.FromResult(new LogoutNotification(Issuer, "user-1", "session-1", "jti-1"))
                : throw new LogoutTokenValidationException("The test's validator refuses this token.");
    }

    private sealed class NoKeys : IIssuerKeyResolver
    {
        public IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer, string? keyId = null, CancellationToken cancellationToken = default)
            => AsyncEnumerable.Empty<JsonWebKey>();
    }

    private sealed class RecordingSink : ILogoutNotificationSink
    {
        public List<LogoutNotification> Consumed { get; } = [];

        public Task<string?> ConsumeAsync(
            LogoutNotification notification, CancellationToken cancellationToken = default)
        {
            Consumed.Add(notification);
            return Task.FromResult<string?>(null);
        }
    }

    public async ValueTask InitializeAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();

        builder.Services.AddSingleton<ILogoutTokenValidator, StubValidator>();
        builder.Services.AddSingleton<ILogoutNotificationSink>(_sink);
        builder.Services.AddSingleton<BackChannelLogoutHandler>();

        _host = builder.Build();
        _host.MapBackChannelLogoutEndpoint(Route);

        await _host.StartAsync();
    }

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private Task<HttpResponseMessage> PostAsync(HttpContent content)
        => _host.GetTestClient().PostAsync(Route, content, TestContext.Current.CancellationToken);

    private static FormUrlEncodedContent Form(string logoutToken)
        => new([new KeyValuePair<string, string>("logout_token", logoutToken)]);

    [Fact]
    public async Task AValidLogoutRequest_Answers200_AndReachesTheSink()
    {
        using var response = await PostAsync(Form(StubValidator.Accepted));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(Issuer, Assert.Single(_sink.Consumed).Issuer);

        // "The RP's response SHOULD include the Cache-Control HTTP response header field with a
        // no-store value" (Section 2.8).
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString());
    }

    [Fact]
    public async Task ARefusedToken_Answers400_WithTheErrorBody_AndNoStore()
    {
        using var response = await PostAsync(Form("something.else.entirely"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_sink.Consumed);

        // Section 2.8 sends the reader to RFC 6749 Section 5.2 for the body's members.
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains(BackChannelLogoutError.ParameterNames.Error, body, StringComparison.Ordinal);
        Assert.Contains(BackChannelLogoutError.InvalidRequest, body, StringComparison.Ordinal);

        // The header is on the refusal too: a cached 400 would keep answering for a token that was
        // only invalid the first time.
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString());
    }

    /// <summary>
    /// Section 2.5 fixes the encoding, and a request arriving as anything else never reaches
    /// validation.
    /// </summary>
    [Fact]
    public async Task AnotherContentType_Answers400()
    {
        using var response = await PostAsync(
            new StringContent(StubValidator.Accepted, null, MediaTypeNames.Application.Json));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_sink.Consumed);
    }

    // RFC 6749 section 5.2, where Section 2.8 sends the reader: error_description "MUST NOT include characters outside
    // the set %x20-21 / %x23-5B / %x5D-7E", and the refusal quotes the media type.
    [Fact]
    public async Task ARefusalQuotingTheRequest_IsDescribedInCharactersTheRfcAllows()
    {
        var content = new StringContent(StubValidator.Accepted);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse("application/json; charset=\"utf-8\"");

        using var response = await PostAsync(content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Matches(
            @"^[\x20-\x21\x23-\x5B\x5D-\x7E]+$",
            await MemberOf(response, BackChannelLogoutError.ParameterNames.Description));
    }

    // RFC 7519 section 7.2 has a recipient refuse a header or claims set that is not completely valid JSON, and lets it
    // refuse a repeated name (section 4). The validator here is the package's own.
    [Theory]
    [InlineData("""{"alg":"RS256","typ":"\ud800"}""", "{}")]
    [InlineData("""{"alg":"RS256","alg":"RS256"}""", "{}")]
    [InlineData(
        """{"alg":"RS256"}""",
        """{"iss":"\ud800","jti":"1","exp":4102444800,"events":{"http://schemas.openid.net/event/backchannel-logout":{}}}""")]
    [InlineData("""{"alg":"RS256"}""", """{"iss":"https://op.example.com","iss":"https://op.example.com"}""")]
    public async Task ATokenWhosePartsCannotBeRead_Answers400(string header, string claims)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<IIssuerKeyResolver, NoKeys>();
        builder.Services.AddSingleton<ILogoutNotificationSink>(_sink);
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddSecurityEvents();
        builder.Services.AddBackChannelLogoutReceiver(new BackChannelLogoutValidationOptions
        {
            ExpectedAudience = "client-1",
            ExpectedIssuers = [Issuer],
        });
        await using var host = builder.Build();
        host.MapBackChannelLogoutEndpoint(Route);
        await host.StartAsync(TestContext.Current.CancellationToken);

        using var response = await host.GetTestClient().PostAsync(
            Route, Form($"{Encoded(header)}.{Encoded(claims)}.AA"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            BackChannelLogoutError.InvalidRequest, await MemberOf(response, BackChannelLogoutError.ParameterNames.Error));
        Assert.Empty(_sink.Consumed);
    }

    private static string Encoded(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));

    private static async Task<string> MemberOf(HttpResponseMessage response, string name)
    {
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        return body![name]!.GetValue<string>();
    }
}
