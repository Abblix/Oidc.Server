// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Client;

internal union EndpointSearch(AuthZenEndpoints, AuthZenUndiscovered);

/// <summary>The addresses to call: the configured ones, or those the metadata names.</summary>
internal sealed class EndpointSource(IAuthZenDiscovery discovery, IOptions<AuthZenClientOptions> options)
{
    public async Task<EndpointSearch> FindAsync(CancellationToken cancellationToken)
    {
        if (options.Value.Endpoints is { } configured)
            return configured;

        return await discovery.DiscoverAsync(cancellationToken) switch
        {
            AuthZenUndiscovered undiscovered => undiscovered,
            AuthZenMetadata metadata => AuthZenEndpoints.TryRead(metadata, options.Value.AllowHttp, out var endpoints)
                ? endpoints
                : throw new InvalidOperationException("The metadata was admitted with an address that cannot be called."),
        };
    }
}
