// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.SecureHttpFetch;

/// <summary>
/// Default <see cref="ISecureUriValidator"/> implementation: applies the scheme allow-list and the
/// internal-hostname / private-or-reserved IP-literal rules from <see cref="SecureHttpFetchOptions"/>.
/// </summary>
/// <remarks>
/// A configuration that lifts the scheme restriction is reported once, when this singleton is
/// created, under this type's own log category. A report rather than a refusal, because an empty
/// list is a statement a deployment may mean; the category makes the message separately silenceable
/// the same way <see cref="SsrfGuardWatch"/>'s is.
/// </remarks>
public partial class SecureUriValidator : ISecureUriValidator
{
    private readonly IOptions<SecureHttpFetchOptions> options;

    /// <summary>
    /// Creates the validator and reports a lifted scheme restriction, once, when the configuration
    /// states one.
    /// </summary>
    /// <param name="options">The fetch policy this validator enforces.</param>
    /// <param name="logger">Carries the one-time report.</param>
    public SecureUriValidator(IOptions<SecureHttpFetchOptions> options, ILogger<SecureUriValidator> logger)
    {
        this.options = options;

        if (options.Value.AllowedSchemes is { Length: 0 })
            LogSchemeRestrictionLifted(logger);
    }

    /// <summary>
    /// Reports whether a URI is one of the destinations named in
    /// <see cref="SecureHttpFetchOptions.AllowedDestinations"/>.
    /// </summary>
    /// <param name="uri">The URI about to be reached.</param>
    /// <param name="allowedDestinations">The configured permissions, which may be absent.</param>
    /// <returns><c>true</c> when the URI matches one of them.</returns>
    /// <remarks>
    /// Static because two separate refusals have to honour the same permission: the synchronous policy
    /// below, and the address rule <see cref="SsrfValidatingHttpMessageHandler"/> connects by. A permission
    /// honoured by only one of them passes validation and then dies at the request - which reads as a
    /// working allow-list in every test of this class, and fails only against a live service.
    /// <para>
    /// An entry with no path of its own (<c>/</c>) matches the whole origin; an entry carrying a path
    /// matches that path exactly. Comparison of scheme and host ignores case as RFC 3986 Section 6.2.2.1
    /// requires, while the path is compared as written, because the same section leaves it case-sensitive.
    /// </para>
    /// </remarks>
    public static bool IsAllowedDestination(Uri uri, Uri[]? allowedDestinations)
        => allowedDestinations is { Length: > 0 } destinations &&
           Array.Exists(destinations, allowed =>
               allowed.IsAbsoluteUri &&
               IsSameOrigin(uri, allowed) &&
               PathIsCoveredBy(uri, allowed));

    private static bool IsSameOrigin(Uri uri, Uri allowed)
        => string.Equals(uri.Scheme, allowed.Scheme, StringComparison.OrdinalIgnoreCase) &&
           string.Equals(uri.Host, allowed.Host, StringComparison.OrdinalIgnoreCase) &&
           uri.Port == allowed.Port;

    private static bool PathIsCoveredBy(Uri uri, Uri allowed)
        => allowed.AbsolutePath == "/" ||
           string.Equals(uri.AbsolutePath, allowed.AbsolutePath, StringComparison.Ordinal);

    /// <inheritdoc />
    public string? Validate(Uri uri)
    {
        // Guards the public method for a host judging an address of its own: a relative URI would throw from a member
        // read below instead of yielding a verdict.
        if (!uri.IsAbsoluteUri)
            return "A relative URI names no destination, so nothing about it can be judged.";

        // A named destination bypasses everything below, checked first so it lifts the scheme restriction too: reaching
        // an internal service means plain HTTP.
        if (IsAllowedDestination(uri, options.Value.AllowedDestinations))
            return null;

        if (options.Value.EffectiveAllowedSchemes is { Length: > 0 } allowedSchemes &&
            !allowedSchemes.Contains(uri.Scheme, StringComparer.OrdinalIgnoreCase))
        {
            return $"URI scheme '{uri.Scheme}' is not allowed. " +
                   $"Allowed schemes: {string.Join(", ", allowedSchemes)}";
        }

        if (!options.Value.BlockPrivateNetworks)
            return null;

        var hostname = uri.Host;
        if (PrivateNetworks.IsPrivateHostname(hostname))
        {
            return $"Hostname '{hostname}' matches internal hostname pattern. " +
                   $"Request blocked to prevent access to internal infrastructure.";
        }

        if (IPAddress.TryParse(hostname, out var ipAddress) && PrivateNetworks.IsPrivateOrReservedAddress(ipAddress))
        {
            return $"IP address '{ipAddress}' is private/internal. " +
                   $"Request blocked to prevent access to internal infrastructure.";
        }

        return null;
    }
}
