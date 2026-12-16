// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.E2E.TestHost.TestStubs;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

public static class HttpClientConsentOverrideExtensions
{
    // null: no consent opinion, so the request's value stands; empty: every entry denied (access_denied);
    // non-empty: exactly this set reaches the access token.
    public static IDisposable UseConsentOverride(this HttpClient client, JsonArray? grantedAuthorizationDetails)
    {
        var headerValue = grantedAuthorizationDetails?.ToJsonString() ?? "null";
        client.DefaultRequestHeaders.Remove(TestConsentOverrideMiddleware.HeaderName);
        client.DefaultRequestHeaders.Add(TestConsentOverrideMiddleware.HeaderName, headerValue);
        return new RemoveHeaderOnDispose(client);
    }

    private sealed class RemoveHeaderOnDispose(HttpClient client) : IDisposable
    {
        public void Dispose() =>
            client.DefaultRequestHeaders.Remove(TestConsentOverrideMiddleware.HeaderName);
    }
}
