// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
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

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(StatusCodes.Status302Found)]
    [InlineData(StatusCodes.Status307TemporaryRedirect)]
    public async Task RedirectedDecisionRequest_IsRefused_AndNotFollowed(int status)
    {
        var followed = 0;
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
        services.AddAuthZenClient(options =>
        {
            options.Endpoints = AuthZenEndpoints.AtDefaultPaths(new Uri(app.Urls.First()));
            options.AllowHttp = true;
        });
        await using var provider = services.BuildServiceProvider();

        var outcome = await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            new AccessEvaluationRequest(), cancellationToken: Cancellation);

        Assert.Equal((HttpStatusCode)status, Assert.IsType<AuthZenRefused>(outcome.Value).StatusCode);
        Assert.Equal(0, followed);
    }
}
