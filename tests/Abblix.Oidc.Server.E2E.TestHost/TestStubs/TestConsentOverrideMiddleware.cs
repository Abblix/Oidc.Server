// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;

namespace Abblix.Oidc.Server.E2E.TestHost.TestStubs;

// The header holds the authorization_details array the provider is to grant, or "null" for no opinion, which
// keeps the request's value. No header means no override.
public sealed class TestConsentOverrideMiddleware(RequestDelegate next)
{
    public const string HeaderName = "X-Test-Consent-Override-AuthorizationDetails";

    public const string PresenceItemKey = "test.consent-override.authorization-details.present";

    public const string ValueItemKey = "test.consent-override.authorization-details.value";

    private const string NullSentinel = "null";

    public Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Headers.TryGetValue(HeaderName, out var headerValue))
        {
            context.Items[PresenceItemKey] = true;
            var raw = headerValue.ToString();
            if (!string.Equals(raw, NullSentinel, StringComparison.Ordinal) && !string.IsNullOrEmpty(raw))
            {
                context.Items[ValueItemKey] = JsonNode.Parse(raw) as JsonArray;
            }
        }

        return next(context);
    }
}
