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
using Abblix.AuthZen.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using HttpProtocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// What the API answers when the policy fails, and that every answer carries the caller's request identifier.
public sealed class AuthZenServerFailureTests
{
    private const string Identifier = "https://pdp.example.com";
    private const string RequestId = "bfe9eb29-ab87-4ca3-be83-a1d5d8305716";
    private const string Secret = "the connection string";

    private const string Question = """
        {"subject": {"type": "user", "id": "alice"}, "action": {"name": "can_read"}, "resource": {"type": "document", "id": "ID"}}
        """;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private readonly Recorder _log = new();
    private Exception? _escaped;

    // No middleware and no exception handler: the endpoint group answers by itself.
    [Theory]
    [InlineData(AuthZenPaths.Evaluation)]
    [InlineData(AuthZenPaths.Evaluations)]
    [InlineData(AuthZenPaths.SearchSubject)]
    [InlineData(AuthZenPaths.SearchResource)]
    [InlineData(AuthZenPaths.SearchAction)]
    public async Task FailingPolicy_IsA500_WithAFixedMessageAndTheIdentifier(string path)
    {
        using var host = await StartAsync();

        using var response = await PostAsync(host, path, Question.Replace("ID", "failing", StringComparison.Ordinal));

        await IsTheFixed500Async(response);
        var entry = Assert.Single(_log.Errors);
        Assert.Equal(Secret, entry.Message);
        Assert.Equal(16001, Assert.Single(_log.ErrorIds));
    }

    // Construction fails before any handler runs, and is a failure of the policy as much as any.
    [Fact]
    public async Task PolicyThatCannotBeBuilt_IsAFixed500()
    {
        using var host = await StartAsync(services => services.AddScoped<IPolicyDecisionPoint>(
            _ => throw new InvalidOperationException(Secret)));

        using var response = await PostAsync(host, AuthZenPaths.Evaluation, Question);

        await IsTheFixed500Async(response);
    }

    // An answer that cannot be written fails after the handler has returned it.
    [Fact]
    public async Task AnswerThatCannotBeWritten_IsAFixed500()
    {
        using var host = await StartAsync();

        using var response = await PostAsync(host, AuthZenPaths.Evaluation, Question.Replace("ID", "unwritable", StringComparison.Ordinal));

        await IsTheFixed500Async(response);
    }

    // A real server takes a few kilobytes of an answer before the serializer reaches what it cannot write, and none
    // of them may go out.
    [Fact]
    public async Task AnswerThatCannotBeWritten_IsAFixed500_OverARealServer()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddAuthZen<Failing>().Configure(options => options.PolicyDecisionPoint = Identifier);
        await using var app = builder.Build();
        app.MapAuthZenEndpoints();
        await app.StartAsync(Cancellation);

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        using var request = new HttpRequestMessage(HttpMethod.Post, AuthZenPaths.Evaluation);
        request.Content = new StringContent(
            Question.Replace("ID", "unwritable", StringComparison.Ordinal), Encoding.UTF8, "application/json");
        request.Headers.Add(AuthZenHeaders.RequestId, RequestId);
        using var response = await client.SendAsync(request, Cancellation);

        await IsTheFixed500Async(response);
    }

    [Theory]
    [InlineData(AuthZenPaths.Evaluation)]
    [InlineData(AuthZenPaths.Metadata)]
    public async Task AnswerOverARealServer_IsJsonOfAStatedLength(string path)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddAuthZen<Failing>().Configure(options => options.PolicyDecisionPoint = Identifier);
        await using var app = builder.Build();
        app.MapAuthZenEndpoints();
        app.MapAuthZenMetadata();
        await app.StartAsync(Cancellation);

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        using var request = new HttpRequestMessage(
            path == AuthZenPaths.Metadata ? HttpMethod.Get : HttpMethod.Post, path);
        if (path != AuthZenPaths.Metadata)
        {
            request.Content = new StringContent(
                Question.Replace("ID", "1", StringComparison.Ordinal), Encoding.UTF8, "application/json");
        }

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Cancellation);
        var length = response.Content.Headers.ContentLength;
        var body = await response.Content.ReadAsByteArrayAsync(Cancellation);

        Assert.Equal("application/json; charset=utf-8", response.Content.Headers.ContentType?.ToString());
        Assert.Equal(body.Length, length);
        string[] headers = path == AuthZenPaths.Metadata
            ? ["Cache-Control", "Content-Length", "Content-Type", "Date", "Server"]
            : ["Content-Length", "Content-Type", "Date", "Server"];
        Assert.Equal(
            headers,
            response.Headers.Concat(response.Content.Headers).Select(header => header.Key).Order(StringComparer.Ordinal));
    }

    // Once the answer has begun there is no status left to set, so the failure is the pipeline's.
    [Fact]
    public async Task FailureAfterTheAnswerHasBegun_GoesOn()
    {
        using var host = await StartAsync();

        await Record.ExceptionAsync(async () =>
        {
            using var response = await PostAsync(
                host, AuthZenPaths.Evaluation, Question.Replace("ID", "started", StringComparison.Ordinal));
            await response.Content.ReadAsStringAsync(Cancellation);
        });

        Assert.IsType<InvalidOperationException>(_escaped);
        Assert.Empty(_log.Errors);
    }

    // A caller that goes away while still sending is not the decision point failing.
    [Fact]
    public async Task BodyThatCannotBeRead_IsA400_AndNoFailureOfTheDecisionPoint()
    {
        using var host = await StartAsync(configure: app => app.Use((context, next) =>
        {
            context.Request.Body = new BrokenBody();
            return next(context);
        }));

        using var response = await PostAsync(host, AuthZenPaths.Evaluation, Question);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("The request body could not be read.", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Empty(_log.Errors);
    }

    // What a real server throws into the body read when the caller resets its stream.
    [Fact]
    public async Task StreamResetWhileSendingTheBody_IsNoFailureOfTheDecisionPoint()
    {
        var served = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(
            IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2));
        builder.Logging.AddProvider(_log);
        builder.Services.AddAuthZen<Failing>().Configure(options => options.PolicyDecisionPoint = Identifier);
        await using var app = builder.Build();
        app.Use(async (context, next) =>
        {
            try
            {
                reading.TrySetResult();
                await next(context);
            }
            finally
            {
                served.TrySetResult();
            }
        });
        app.MapAuthZenEndpoints();
        await app.StartAsync(Cancellation);

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        using var reset = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        using var request = new HttpRequestMessage(HttpMethod.Post, AuthZenPaths.Evaluation)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new UnfinishedContent(),
        };
        var sending = client.SendAsync(request, reset.Token);
        await reading.Task.WaitAsync(TimeSpan.FromSeconds(30), Cancellation);
        await Task.Delay(TimeSpan.FromMilliseconds(200), Cancellation);
        await reset.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
        await served.Task.WaitAsync(TimeSpan.FromSeconds(30), Cancellation);
        Assert.Empty(_log.Errors);
    }

    [Theory]
    [InlineData("bad-request", typeof(BadHttpRequestException))]
    [InlineData("cancelled", typeof(OperationCanceledException))]
    public async Task WhatTheCallerDid_KeepsItsMeaning(string id, Type escaping)
    {
        using var host = await StartAsync();

        await Record.ExceptionAsync(async () =>
        {
            using var response = await PostAsync(host, AuthZenPaths.Evaluation, Question.Replace("ID", id, StringComparison.Ordinal));
        });

        Assert.IsAssignableFrom(escaping, _escaped);
        Assert.Empty(_log.Errors);
    }

    // A policy that gave up on its own is failing, not cancelled by the caller.
    [Fact]
    public async Task CancellationOfThePolicysOwn_IsAFailure()
    {
        using var host = await StartAsync();

        using var response = await PostAsync(host, AuthZenPaths.Evaluation, Question.Replace("ID", "timed-out", StringComparison.Ordinal));

        await IsTheFixed500Async(response);
    }

    [Fact]
    public async Task HostsExceptionHandler_IsNotAskedAboutThePolicy()
    {
        var handled = false;
        using var host = await StartAsync(configure: app => app.UseExceptionHandler(failure => failure.Run(context =>
        {
            handled = context.Features.Get<IExceptionHandlerFeature>() is not null;
            return Task.CompletedTask;
        })));

        using var response = await PostAsync(host, AuthZenPaths.Evaluation, Question.Replace("ID", "failing", StringComparison.Ordinal));

        await IsTheFixed500Async(response);
        Assert.False(handled);
    }

    // The identifier in the path of the decision point does not say where the host mapped the endpoints.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryAnswerOfTheEndpoints_CarriesTheIdentifier(bool middleware)
    {
        using var host = await StartAsync(
            configure: app =>
            {
                if (middleware)
                    app.UseAuthZenRequestId();
            },
            prefix: "/elsewhere");

        foreach (var (path, body, contentType, status) in new[]
        {
            (AuthZenPaths.Evaluation, Question.Replace("ID", "1", StringComparison.Ordinal), "application/json", 200),
            (AuthZenPaths.Evaluation, "{}", "application/json", 400),
            (AuthZenPaths.Evaluation, "{}", null, 415),
            (AuthZenPaths.Evaluation, Question.Replace("ID", "refused", StringComparison.Ordinal), "application/json", 403),
            (AuthZenPaths.Evaluation, Question.Replace("ID", "failing", StringComparison.Ordinal), "application/json", 500),
        })
        {
            using var response = await PostAsync(host, "/elsewhere" + path, body, contentType);

            Assert.True(status == (int)response.StatusCode && response.Headers.Contains(AuthZenHeaders.RequestId), $"{contentType} {body} {(int)response.StatusCode} {response.Headers}");
            Assert.Equal([RequestId], response.Headers.GetValues(AuthZenHeaders.RequestId));
        }
    }

    private static async Task IsTheFixed500Async(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync(Cancellation);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("text/plain", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("The decision point could not answer this request.", body);
        Assert.Equal([RequestId], response.Headers.GetValues(AuthZenHeaders.RequestId));
    }

    private Task<IHost> StartAsync(
        Action<IServiceCollection>? services = null,
        Action<IApplicationBuilder>? configure = null,
        string prefix = "")
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(collection =>
                {
                    collection.AddRouting();
                    collection.AddHttpContextAccessor();
                    collection.AddLogging(logging => logging.AddProvider(_log));
                    collection.AddAuthZen<Failing>().Configure(options => options.PolicyDecisionPoint = Identifier);
                    collection.AddAuthZenSubjectSearch<Failing>();
                    collection.AddAuthZenResourceSearch<Failing>();
                    collection.AddAuthZenActionSearch<Failing>();
                    services?.Invoke(collection);
                })
                .Configure(app =>
                {
                    app.Use(async (context, next) =>
                    {
                        try
                        {
                            await next(context);
                        }
                        catch (Exception escaped)
                        {
                            _escaped = escaped;
                            throw;
                        }
                    });
                    configure?.Invoke(app);
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapGroup(prefix).MapAuthZenEndpoints());
                }))
            .StartAsync(Cancellation);

    private static async Task<HttpResponseMessage> PostAsync(
        IHost host, string path, string body, string? contentType = "application/json")
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path);
        request.Content = new StringContent(body, Encoding.UTF8);
        request.Content.Headers.ContentType = contentType is null ? null : new MediaTypeHeaderValue(contentType);
        request.Headers.Add(AuthZenHeaders.RequestId, RequestId);

        using var client = host.GetTestClient();
        return await client.SendAsync(request, Cancellation);
    }

    private sealed class BrokenBody : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => throw new IOException("The client reset the request stream.");

        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
            => throw new IOException("The client reset the request stream.");
    }

    // The beginning of a body whose end never comes.
    private sealed class UnfinishedContent : HttpContent
    {
        public UnfinishedContent() => Headers.ContentType = new MediaTypeHeaderValue("application/json");

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            => SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(
            Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            await stream.WriteAsync("{\"subject\": "u8.ToArray(), cancellationToken);
            await stream.FlushAsync(cancellationToken);
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    // What the policy does is named by the id of the resource.
    private sealed class Failing(IHttpContextAccessor? http = null)
        : IPolicyDecisionPoint, ISubjectSearch, IResourceSearch, IActionSearch
    {
        public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => ValueTask.FromResult(
                question.Resource.Id == "refused" ? new PdpRefusal(StatusCodes.Status403Forbidden, "Not yours.") : null);

        // Not a number has no form in JSON, so writing fails after the policy has returned.
        public Task<AuthZenDecision> EvaluateAsync(
            AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
            => question.Resource.Id switch
            {
                "failing" => throw new InvalidOperationException(Secret),
                "bad-request" => throw new BadHttpRequestException("Too large.", StatusCodes.Status413PayloadTooLarge),
                "cancelled" => Cancelled(),
                "timed-out" => throw new OperationCanceledException(Secret),
                "unwritable" => Task.FromResult(new AuthZenDecision
                {
                    Decision = true,
                    Context = new JsonObject { ["padding"] = new string('x', 3_000), ["broken"] = double.NaN },
                }),
                "started" => StartedAsync(),
                _ => Task.FromResult(new AuthZenDecision { Decision = true }),
            };

        private async Task<AuthZenDecision> StartedAsync()
        {
            await http!.HttpContext!.Response.StartAsync();
            throw new InvalidOperationException(Secret);
        }

        private Task<AuthZenDecision> Cancelled()
        {
            var context = http!.HttpContext!;
            context.RequestAborted = new CancellationToken(canceled: true);
            throw new OperationCanceledException(context.RequestAborted);
        }

        ValueTask<PdpRefusal?> IActionSearch.ScreenAsync(
            ActionSearchQuestion question, CancellationToken cancellationToken)
            => default;

        public Task<ActionSearchAnswer> SearchAsync(ActionSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException(Secret);

        ValueTask<PdpRefusal?> IResourceSearch.ScreenAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => default;

        public Task<ResourceSearchAnswer> SearchAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException(Secret);

        ValueTask<PdpRefusal?> ISubjectSearch.ScreenAsync(
            SubjectSearchQuestion question, CancellationToken cancellationToken)
            => default;

        public Task<SubjectSearchAnswer> SearchAsync(SubjectSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException(Secret);
    }

    private sealed class Recorder : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<Exception> Errors { get; } = [];

        public ConcurrentQueue<int> ErrorIds { get; } = [];

        public ILogger CreateLogger(string categoryName)
            => categoryName.StartsWith("Abblix", StringComparison.Ordinal) ? this : Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= LogLevel.Error && exception is not null)
            {
                Errors.Enqueue(exception);
                ErrorIds.Enqueue(eventId.Id);
            }
        }

        public void Dispose()
        {
        }
    }
}
