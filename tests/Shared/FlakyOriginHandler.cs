// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Abblix.Tests.Shared;

// A retry shows here as a request count rather than being inferred from a handler being present.
public sealed class FlakyOriginHandler(int failuresBeforeSuccess, string? successContent = null)
    : HttpMessageHandler
{
    public int Requests { get; private set; }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        Requests++;

        // 503 is what the standard pipeline treats as worth retrying; a 400 would prove nothing, since the
        // pipeline is right not to repeat it.
        if (Requests <= failuresBeforeSuccess)
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        var response = new HttpResponseMessage(HttpStatusCode.OK);
        if (successContent is not null)
            response.Content = new StringContent(successContent, Encoding.UTF8, "application/json");

        return Task.FromResult(response);
    }
}
