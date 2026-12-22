// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>The HTTP transport the requests for decisions and searches travel on.</summary>
public static class AuthZenDecisionTransport
{
    /// <summary>
    /// The name the client is registered under, published so a host can configure it without copying the string:
    /// <c>services.AddHttpClient(AuthZenDecisionTransport.HttpClientName)</c> reaches the same client.
    /// </summary>
    /// <remarks>
    /// Its primary handler follows no redirect. A host sets a proxy or a client certificate with
    /// <c>UseSocketsHttpHandler</c> on the builder <c>AddAuthZenClient</c> returns, which changes this handler and leaves
    /// redirects off. A primary handler set through <c>ConfigureHttpClientDefaults</c> does not reach this client. One
    /// put in its place has to turn redirects off itself: a followed redirect can turn the request into another one and
    /// read the answer to that as the decision.
    /// </remarks>
    public const string HttpClientName = "Abblix.AuthZen.Decision";
}
