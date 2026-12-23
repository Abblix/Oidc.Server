// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Sockets;
using System.Text;
using Abblix.AuthZen.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// Over Kestrel and a raw connection: a header with a letter outside ASCII, or a header sent twice, is what a
// server really receives, and only a real one refuses to write it back.
public sealed class AuthZenRequestIdTests
{
    private const string Body = """
        {"subject": {"type": "user", "id": "alice"}, "action": {"name": "can_read"}, "resource": {"type": "document", "id": "1"}}
        """;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private readonly Asked _asked = new();

    [Theory]
    [InlineData("requ\u00eate")]
    [InlineData("one\ttwo")]
    [InlineData("printable", "requ\u00eate")]
    public async Task IdentifierThatCannotBeEchoed_IsRefused_BeforeThePolicyIsAsked(params string[] identifiers)
    {
        var (status, _, answer) = await SendAsync(identifiers);

        Assert.Equal(400, status);
        Assert.Contains("X-Request-ID", answer, StringComparison.Ordinal);
        Assert.Equal(0, _asked.Times);
    }

    [Theory]
    [InlineData("bfe9eb29 ~!")]
    [InlineData("first", "second")]
    public async Task PrintableIdentifier_IsEchoed(params string[] identifiers)
    {
        var (status, echoed, _) = await SendAsync(identifiers);

        Assert.Equal(200, status);
        Assert.Equal(identifiers, echoed);
        Assert.Equal(1, _asked.Times);
    }

    // The endpoints refuse it on their own, where the host left the middleware out.
    [Fact]
    public async Task IdentifierThatCannotBeEchoed_IsRefused_WithoutTheMiddleware()
    {
        var (status, _, answer) = await SendAsync(["requ\u00eate"], middleware: false);

        Assert.Equal(400, status);
        Assert.Contains("X-Request-ID", answer, StringComparison.Ordinal);
        Assert.Equal(0, _asked.Times);
    }

    private async Task<(int Status, string[] Echoed, string Body)> SendAsync(string[] identifiers, bool middleware = true)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(_asked);
        builder.Services.AddAuthZen<Counting>()
            .Configure(options => options.PolicyDecisionPoint = "https://pdp.example.com");
        await using var app = builder.Build();
        if (middleware)
            app.UseAuthZenRequestId();
        app.MapAuthZenEndpoints();
        await app.StartAsync(Cancellation);

        var address = new Uri(app.Urls.First());
        using var connection = new TcpClient();
        await connection.ConnectAsync(IPAddress.Loopback, address.Port, Cancellation);
        await using var stream = connection.GetStream();

        var headers = string.Concat(identifiers.Select(identifier => $"X-Request-ID: {identifier}\r\n"));
        var request = $"POST {AuthZenPaths.Evaluation} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
            + $"Content-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(Body)}\r\n{headers}\r\n{Body}";
        await stream.WriteAsync(Encoding.UTF8.GetBytes(request), Cancellation);

        using var reader = new StreamReader(stream, Encoding.UTF8);
        var response = (await reader.ReadToEndAsync(Cancellation)).Split("\r\n\r\n", 2);
        var head = response[0].Split("\r\n");

        return (
            int.Parse(head[0].Split(' ')[1], System.Globalization.CultureInfo.InvariantCulture),
            [.. head.Where(line => line.StartsWith("X-Request-ID: ", StringComparison.OrdinalIgnoreCase))
                .Select(line => line["X-Request-ID: ".Length..])],
            response[1]);
    }

    private sealed class Asked
    {
        public int Times { get; set; }
    }

    private sealed class Counting(Asked asked) : IPolicyDecisionPoint
    {
        public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
        {
            asked.Times++;
            return default;
        }

        public Task<AuthZenDecision> EvaluateAsync(
            AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
            => Task.FromResult(new AuthZenDecision { Decision = true });

        public Task<ActionSearchAnswer> SearchActionsAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(Counting)} is not asked for actions.");

        public ValueTask<PdpRefusal?> ScreenResourceSearchAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(Counting)} is not asked for resources.");

        public Task<ResourceSearchAnswer> SearchResourcesAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(Counting)} is not asked for resources.");
    }
}
