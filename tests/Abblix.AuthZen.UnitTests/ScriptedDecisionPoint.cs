// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Text;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.AuthZen.UnitTests;

// Answers with literal bodies, so the client is judged against the specification and not against our own server.
internal sealed class ScriptedDecisionPoint : HttpMessageHandler
{
    public static readonly Uri BaseAddress = new("https://pdp.example.com/realm1/");

    private readonly Queue<Func<CancellationToken, Task<HttpResponseMessage>>> _answers = new();

    public List<(Uri? Address, string? ContentType, string? RequestId, string Body)> Received { get; } = [];

    public List<HttpMethod> Methods { get; } = [];

    public ScriptedDecisionPoint Answers(
        string body, HttpStatusCode status = HttpStatusCode.OK, string? requestId = null, string mediaType = "application/json")
    {
        _answers.Enqueue(_ =>
        {
            var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, mediaType) };
            if (requestId is not null)
                response.Headers.Add(AuthZenHeaders.RequestId, requestId);

            return Task.FromResult(response);
        });
        return this;
    }

    public ScriptedDecisionPoint Does(Func<CancellationToken, Task<HttpResponseMessage>> answer)
    {
        _answers.Enqueue(answer);
        return this;
    }

    public IAuthZenClient Client(TimeProvider? time = null, Action<AuthZenClientOptions>? configure = null)
        => Services(
            options =>
            {
                options.Endpoints = AuthZenEndpoints.AtDefaultPaths(BaseAddress);
                configure?.Invoke(options);
            },
            time).GetRequiredService<IAuthZenClient>();

    public ServiceProvider Services(Action<AuthZenClientOptions> configure, TimeProvider? time = null)
    {
        var services = new ServiceCollection();
        if (time is not null)
            services.AddSingleton(time);

        services.AddAuthZenClient(configure).ConfigurePrimaryHttpMessageHandler(() => this);
        services.AddHttpClient(AuthZenClientServiceCollectionExtensions.MetadataHttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => this);

        return services.BuildServiceProvider();
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Methods.Add(request.Method);
        Received.Add((
            request.RequestUri,
            request.Content?.Headers.ContentType?.MediaType,
            request.Headers.TryGetValues(AuthZenHeaders.RequestId, out var ids) ? string.Join(',', ids) : null,
            request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken)));

        return await _answers.Dequeue()(cancellationToken);
    }
}
