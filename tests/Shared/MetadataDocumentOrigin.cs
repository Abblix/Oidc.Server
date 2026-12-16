// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Abblix.Tests.Shared;

public sealed class MetadataDocumentOrigin : HttpMessageHandler
{
    private readonly ConcurrentDictionary<string, Func<Task<HttpResponseMessage>>> _answers = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<HttpRequestMessage> _requests = new();

    public void Serve(string url, string json, string? cacheControl = null)
        => Answer(url, () =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
            if (cacheControl is not null)
                response.Headers.TryAddWithoutValidation("Cache-Control", cacheControl);

            return response;
        });

    public void Answer(string url, Func<HttpResponseMessage> answer)
        => _answers[url] = () => Task.FromResult(answer());

    // Asynchronous, so a test can hold a request open without holding a thread.
    public void AnswerAsync(string url, Func<Task<HttpResponseMessage>> answer) => _answers[url] = answer;

    public void Unreachable(string url) => Answer(url, () => throw new HttpRequestException("unreachable"));

    public IReadOnlyCollection<HttpRequestMessage> Requests => _requests;

    public int RequestsTo(string url)
        => _requests.Count(request => string.Equals(request.RequestUri?.AbsoluteUri, url, StringComparison.Ordinal));

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        _requests.Enqueue(request);
        var url = request.RequestUri?.AbsoluteUri ?? string.Empty;
        return _answers.TryGetValue(url, out var answer)
            ? answer()
            : Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
    }
}
