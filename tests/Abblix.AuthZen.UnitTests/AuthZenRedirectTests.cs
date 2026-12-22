// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Sockets;
using Abblix.AuthZen.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenRedirectTests
{
    private const string Elsewhere = "/elsewhere";
    private const string Named = "documents";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    // The host's own setting goes through UseSocketsHttpHandler, the way the documentation sets a proxy or a certificate.
    [Theory]
    [InlineData(StatusCodes.Status302Found, false, null)]
    [InlineData(StatusCodes.Status307TemporaryRedirect, false, null)]
    [InlineData(StatusCodes.Status302Found, true, null)]
    [InlineData(StatusCodes.Status307TemporaryRedirect, true, null)]
    [InlineData(StatusCodes.Status302Found, false, Named)]
    [InlineData(StatusCodes.Status307TemporaryRedirect, true, Named)]
    public async Task RedirectedDecisionRequest_IsRefused_AndNotFollowed(int status, bool hostSetsHandler, string? name)
    {
        var followed = 0;
        var connected = 0;
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();
        app.MapPost(AuthZenPaths.Evaluation, context =>
        {
            context.Response.StatusCode = status;
            context.Response.Headers.Location = Elsewhere;
            return Task.CompletedTask;
        });
        app.Map(Elsewhere, () =>
        {
            followed++;
            return Results.Text("""{"decision": true}""", "application/json");
        });
        await app.StartAsync(Cancellation);

        var services = new ServiceCollection();
        Action<AuthZenClientOptions> configure = options =>
        {
            options.Endpoints = AuthZenEndpoints.AtDefaultPaths(new Uri(app.Urls.First()));
            options.AllowHttp = true;
        };
        var client = name is null
            ? services.AddAuthZenClient(configure)
            : services.AddAuthZenClient(name, configure);
        if (hostSetsHandler)
        {
            client.UseSocketsHttpHandler((handler, _) => handler.ConnectCallback = async (connection, cancellationToken) =>
            {
                connected++;
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(connection.DnsEndPoint, cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            });
        }
        await using var provider = services.BuildServiceProvider();

        var outcome = await provider.GetRequiredKeyedService<IAuthZenClient>(name).EvaluateAsync(
            new AccessEvaluationRequest(), cancellationToken: Cancellation);

        Assert.Equal((HttpStatusCode)status, Assert.IsType<AuthZenRefused>(outcome.Value).StatusCode);
        Assert.Equal(0, followed);
        Assert.Equal(hostSetsHandler ? 1 : 0, connected);
    }
}
