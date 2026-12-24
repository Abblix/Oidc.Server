// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;

namespace Abblix.Oidc.Server.Features.ClientAuthentication;

/// <summary>
/// Reads the audience claim of a client assertion as written, so a value of another kind than a string refuses the
/// claim rather than being stepped over.
/// </summary>
internal static class AudienceClaim
{
    /// <summary>
    /// Answers whether the audience claim names a value <paramref name="accepts"/> takes, as a string.
    /// </summary>
    /// <param name="audience">The audience claim as written.</param>
    /// <param name="accepts">Whether a value is one the caller accepts.</param>
    public static bool Names(JsonNode? audience, Func<string, bool> accepts)
        => audience is JsonValue value && value.TryGetValue<string>(out var written) && accepts(written);

    /// <summary>
    /// The claim as JSON text for a log, or the name of its kind where it holds text no encoder accepts.
    /// </summary>
    /// <param name="audience">The audience claim as written.</param>
    public static string? AsWritten(JsonNode? audience)
    {
        try
        {
            return audience?.ToJsonString();
        }
        catch (InvalidOperationException)
        {
            return audience?.GetValueKind().ToString();
        }
    }
}
