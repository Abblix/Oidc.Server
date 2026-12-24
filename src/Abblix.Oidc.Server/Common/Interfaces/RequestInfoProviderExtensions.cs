// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Common.Interfaces;

/// <summary>
/// Reads the caller's address in the form a budget has to count it by.
/// </summary>
internal static class RequestInfoProviderExtensions
{
    /// <summary>
    /// The address this request came from, an IPv4 address mapped to IPv6 named as the IPv4 address, or null when
    /// the server cannot see an address at all.
    /// </summary>
    /// <param name="requestInfoProvider">The provider naming the request being answered.</param>
    public static string? SourceName(this IRequestInfoProvider requestInfoProvider)
        => requestInfoProvider.RemoteIpAddress switch
        {
            null => null,
            { IsIPv4MappedToIPv6: true } mapped => mapped.MapToIPv4().ToString(),
            var source => source.ToString(),
        };
}
