// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

namespace Abblix.Oidc.Server.E2E.Tests;

internal static class FormPostHelpers
{
    public static async Task<HttpResponseMessage> PostFormAsync(
        HttpClient client,
        Uri endpoint,
        IEnumerable<KeyValuePair<string, string>> form,
        string? dpopProof = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new FormUrlEncodedContent(form),
        };
        if (dpopProof is not null)
            request.WithDPoPHeader(dpopProof);
        return await client.SendAsync(request);
    }
}