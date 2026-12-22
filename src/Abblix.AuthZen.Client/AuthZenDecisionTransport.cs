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
    /// Its primary handler is a <see cref="SocketsHttpHandler"/> that follows no redirect and keeps no cookie. A host
    /// sets a proxy or a client certificate with <c>UseSocketsHttpHandler</c>, on the builder <c>AddAuthZenClient</c>
    /// returns or in <c>ConfigureHttpClientDefaults</c>, and those stay off. A <see cref="SocketsHttpHandler"/> the host
    /// puts in before the registration or through the defaults is kept, with redirects and cookies off and connections
    /// pooled for two minutes; a primary handler of another type is replaced. One put in its place after the
    /// registration has to turn redirects and cookies off itself: a followed redirect can turn the request into another
    /// one and read the answer to that as the decision.
    /// </remarks>
    public const string HttpClientName = "Abblix.AuthZen.Decision";

    /// <summary>The name the client of the registration of that name is registered under.</summary>
    /// <exception cref="ArgumentException">The name is null or empty.</exception>
    public static string HttpClientNameFor(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return $"{HttpClientName}:{name}";
    }
}
