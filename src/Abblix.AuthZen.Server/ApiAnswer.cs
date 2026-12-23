// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Abblix.AuthZen.Server;

/// <summary>
/// What every endpoint of the API answers with besides its own answer: the caller's request identifier (section 10.1.3)
/// and, when the decision point fails, a 500 with an error message string (section 10.1.2).
/// </summary>
/// <remarks>
/// Wrapped around the whole endpoint, so that a failure to build the policy or to write its answer is answered too,
/// and the identifier is echoed wherever the host mapped the endpoints and whatever it put in its pipeline.
/// </remarks>
internal static partial class ApiAnswer
{
    private const string Failed = "The decision point could not answer this request.";

    public static void Wrap(EndpointBuilder endpoint)
    {
        var answer = endpoint.RequestDelegate!;
        endpoint.RequestDelegate = context => AnswerAsync(context, answer);
    }

    private static async Task AnswerAsync(HttpContext context, RequestDelegate answer)
    {
        if (!RequestIdEcho.TryEcho(context, out var refusal))
        {
            await refusal.ExecuteAsync(context);
            return;
        }

        try
        {
            await answer(context);
        }
        catch (Exception exception) when (!context.Response.HasStarted && IsFailure(context, exception))
        {
            // The exception stays on this side: its text is the host's, and may say what a caller must not read.
            var logger = context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ApiAnswer));
            LogFailure(logger, exception);

            await Results.Text(Failed, "text/plain", Encoding.UTF8, StatusCodes.Status500InternalServerError).ExecuteAsync(context);
        }
    }

    // A request the server itself refuses, and one the caller gave up on, keep their own meaning.
    private static bool IsFailure(HttpContext context, Exception exception)
        => exception is not BadHttpRequestException
            && !(exception is OperationCanceledException && context.RequestAborted.IsCancellationRequested);

    [LoggerMessage(Level = LogLevel.Error, Message = "The AuthZEN decision point failed to answer a request.")]
    private static partial void LogFailure(ILogger logger, Exception exception);
}
