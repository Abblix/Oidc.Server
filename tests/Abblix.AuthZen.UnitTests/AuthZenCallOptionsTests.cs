// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.AuthZen.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenCallOptionsTests
{
    private const string Identifier = "https://pdp.example.com";
    private const string Metadata = "/.well-known/authzen-configuration";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ConcurrentCalls_CarryTheirOwnCredential_AndTheMetadataRequestNone()
    {
        var server = new Recording(callsInFlight: 2);
        await using var provider = Services(server).BuildServiceProvider();
        var client = provider.GetRequiredService<IAuthZenClient>();

        await Task.WhenAll(
            client.EvaluateAsync(Evaluation("alice"), Bearer("alice-token"), Cancellation),
            client.EvaluateAsync(Evaluation("bob"), Bearer("bob-token"), Cancellation));

        Assert.Equal(
            [(Metadata, null, null)],
            server.Received.Where(one => one.Path == Metadata).Select(one => (one.Path, one.Subject, one.Authorization)));
        Assert.Equal(
            [("/access/v1/evaluation", "alice", "Bearer alice-token"), ("/access/v1/evaluation", "bob", "Bearer bob-token")],
            server.Received.Where(one => one.Path != Metadata)
                .OrderBy(one => one.Subject)
                .Select(one => (one.Path, one.Subject, one.Authorization)));
    }

    [Theory]
    [InlineData(nameof(IAuthZenClient.EvaluateAsync))]
    [InlineData(nameof(IAuthZenClient.EvaluateManyAsync))]
    [InlineData(nameof(IAuthZenClient.SearchSubjectsAsync))]
    [InlineData(nameof(IAuthZenClient.SearchResourcesAsync))]
    [InlineData(nameof(IAuthZenClient.SearchActionsAsync))]
    public async Task EveryOperation_SendsWhatTheCallCarries(string operation)
    {
        var server = new Recording();
        var services = new ServiceCollection();
        services.AddAuthZenClient(
                options => options.Endpoints = AuthZenEndpoints.AtDefaultPaths(new Uri(Identifier)))
            .ConfigurePrimaryHttpMessageHandler(() => server);
        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IAuthZenClient>();
        var options = Bearer("per-call") with { RequestId = "of-this-call" };

        // What the server answers does not matter: the request is what is judged.
        Task call = operation switch
        {
            nameof(IAuthZenClient.EvaluateAsync) => client.EvaluateAsync(SampleRequests.Evaluation, options, Cancellation),
            nameof(IAuthZenClient.EvaluateManyAsync) => client.EvaluateManyAsync(
                SampleRequests.Batch, options, Cancellation),
            nameof(IAuthZenClient.SearchSubjectsAsync) => client.SearchSubjectsAsync(SampleRequests.Subjects, options, Cancellation),
            nameof(IAuthZenClient.SearchResourcesAsync) => client.SearchResourcesAsync(SampleRequests.Resources, options, Cancellation),
            nameof(IAuthZenClient.SearchActionsAsync) => client.SearchActionsAsync(SampleRequests.Actions, options, Cancellation),
            _ => throw new ArgumentOutOfRangeException(nameof(operation), operation, null),
        };
        await call;

        var received = Assert.Single(server.Received);
        Assert.Equal("Bearer per-call", received.Authorization);
        Assert.Equal("of-this-call", received.RequestId);
    }

    [Fact]
    public async Task CallWithoutOptions_SendsNoAuthorization()
    {
        var server = new Recording();
        await using var provider = Services(server).BuildServiceProvider();

        await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            Evaluation("alice"), cancellationToken: Cancellation);

        Assert.All(server.Received, one => Assert.Null(one.Authorization));
    }

    [Theory]
    [InlineData(false, "Bearer per-call")]
    [InlineData(true, "Bearer handler")]
    public async Task HandlerOfTheHost_RunsAfterTheCredentialIsSet_AndMayReplaceIt(bool overwrites, string sent)
    {
        var server = new Recording();
        var services = Services(server);
        services.AddHttpClient(AuthZenDecisionTransport.HttpClientName)
            .AddHttpMessageHandler(() => new Authorizing(overwrites));
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            Evaluation("alice"), Bearer("per-call"), Cancellation);

        Assert.Equal(sent, server.Received.Single(one => one.Path != Metadata).Authorization);
    }

    [Theory]
    [InlineData(true, "Bearer per-call")]
    [InlineData(false, "Bearer default")]
    public async Task DefaultHeaderOfTheHost_ServesACallWithoutACredential(bool given, string sent)
    {
        var server = new Recording();
        var services = Services(server);
        services.AddHttpClient(
            AuthZenDecisionTransport.HttpClientName,
            http => http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "default"));
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            Evaluation("alice"), given ? Bearer("per-call") : null, Cancellation);

        Assert.Equal(sent, server.Received.Single(one => one.Path != Metadata).Authorization);
    }

    // The factory logs request headers at the Trace level.
    [Fact]
    public async Task Credential_IsNeverLogged()
    {
        var log = new Recorder();
        var services = Services(new Recording());
        services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Trace).AddProvider(log));
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            Evaluation("alice"), Bearer("secret-token"), Cancellation);

        Assert.Contains(log.Messages, message => message.Contains("Authorization", StringComparison.Ordinal));
        Assert.DoesNotContain(log.Messages, message => message.Contains("secret-token", StringComparison.Ordinal));
    }

    [Fact]
    public void Credential_IsNotPrintedWithTheOptions()
    {
        var options = Bearer("secret-token");

        Assert.Equal(nameof(AuthZenCallOptions), options.ToString());
        Assert.Equal(nameof(AuthZenCallOptions), (options with { RequestId = "next" }).ToString());
    }

    private static AuthZenCallOptions Bearer(string token)
        => new() { Authorization = new AuthenticationHeaderValue("Bearer", token) };

    private static AccessEvaluationRequest Evaluation(string subject)
        => SampleRequests.Evaluation with { Subject = new AuthZenEntity { Type = "user", Id = subject } };

    private static ServiceCollection Services(Recording server)
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options => options.PolicyDecisionPoint = Identifier)
            .ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => server);
        return services;
    }

    // Holds the decision requests until all of them have arrived, so they are in flight together.
    private sealed class Recording(int callsInFlight = 1) : HttpMessageHandler
    {
        private readonly TaskCompletionSource _arrived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;

        public ConcurrentQueue<(string Path, string? Subject, string? Authorization, string? RequestId)> Received { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var subject = request.Content is null
                ? null
                : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))?["subject"]?["id"]
                    ?.GetValue<string>();
            Received.Enqueue((
                request.RequestUri!.AbsolutePath,
                subject,
                request.Headers.Authorization?.ToString(),
                request.Headers.TryGetValues(AuthZenHeaders.RequestId, out var ids) ? string.Join(',', ids) : null));

            var body = $$"""
                {"policy_decision_point": "{{Identifier}}", "access_evaluation_endpoint": "{{Identifier}}/access/v1/evaluation"}
                """;
            if (request.Method == HttpMethod.Post)
            {
                if (Interlocked.Increment(ref _calls) == callsInFlight)
                    _arrived.SetResult();
                await _arrived.Task.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
                body = """{"decision": true}""";
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
        }
    }

    private sealed class Authorizing(bool overwrites) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (overwrites || request.Headers.Authorization is null)
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "handler");

            return base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class Recorder : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Messages { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Messages.Enqueue(formatter(state, exception) + exception);

        public void Dispose()
        {
        }
    }
}
