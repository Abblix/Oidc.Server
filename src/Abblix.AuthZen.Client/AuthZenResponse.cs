// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen.Client;

internal static class AuthZenResponse
{
    public static async Task<AuthZenOutcome<TAnswer>> ReadAsync<TAnswer>(
        HttpResponseMessage response, string id, Func<TAnswer, string?> defectOf)
        where TAnswer : class
    {
        TAnswer? answer;
        try
        {
            // Read as a stream, which skips a leading byte order mark (RFC 8259 section 8.1).
            await using var body = await response.Content.ReadAsStreamAsync();
            answer = await JsonSerializer.DeserializeAsync<TAnswer>(body, AuthZenJson.Options);
        }
        // JsonObject refuses a value of another kind with InvalidOperationException, a repeated name with
        // ArgumentException.
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            return new AuthZenMalformed(exception.Message, id);
        }

        if (answer is null)
            return new AuthZenMalformed("The response is null.", id);

        return defectOf(answer) is { } defect
            ? new AuthZenMalformed(defect, id)
            : new AuthZenOutcome<TAnswer>.Answered(answer, id);
    }

    public static async Task<string?> ReadMessageAsync(HttpResponseMessage response)
    {
        try
        {
            return await response.Content.ReadAsStringAsync();
        }
        catch (InvalidOperationException)
        {
            // An unknown charset: the status alone still says what happened.
            return null;
        }
    }
}
