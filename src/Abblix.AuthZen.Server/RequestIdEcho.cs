// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using Microsoft.AspNetCore.Http;

namespace Abblix.AuthZen.Server;

/// <summary>Echoes the caller's request identifier onto the response (section 10.1.3).</summary>
internal static class RequestIdEcho
{
    /// <summary>
    /// Puts the identifier on the response as it starts, or refuses one that is not printable ASCII, which a response
    /// header cannot carry. The header is written at the start of the response because an exception handler clears
    /// the response before writing its own.
    /// </summary>
    public static bool TryEcho(HttpContext context, [NotNullWhen(false)] out IResult? refusal)
    {
        refusal = null;
        if (!context.Request.Headers.TryGetValue(AuthZenHeaders.RequestId, out var requestId))
            return true;

        // A response header cannot carry it, and the failure would come after the decision was drawn.
        if (!requestId.All(AuthZenHeaders.IsRequestId))
        {
            refusal = AuthZenBinding.BadRequest($"'{AuthZenHeaders.RequestId}' must be printable ASCII.");
            return false;
        }

        context.Response.OnStarting(() =>
        {
            context.Response.Headers[AuthZenHeaders.RequestId] = requestId;
            return Task.CompletedTask;
        });
        return true;
    }
}
