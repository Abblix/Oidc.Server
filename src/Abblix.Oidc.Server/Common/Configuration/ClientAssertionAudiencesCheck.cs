// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Common.Configuration;

/// <summary>
/// Refuses, while the host is still starting, a client whose assertion audiences lack the issuer identifier or name a
/// value the enumeration does not define.
/// </summary>
/// <remarks>
/// RFC 10070 section 4 holds every client to the issuer identifier, and the other values only widen what it may write
/// beside that. A set without the issuer would refuse every assertion a conforming client sends, and configuration
/// binds a number to an enumeration whatever its value, so either would otherwise let the host start and fail each
/// authentication of that client, a refusal seen only in the log.
/// </remarks>
public sealed class ClientAssertionAudiencesCheck : IValidateOptions<OidcOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, OidcOptions options)
    {
        var failures = options.Clients
            .Where(client => !IsAccepted(client.ClientAssertionAudiences))
            .Select(client =>
                $"The client '{client.ClientId}' is configured with {nameof(ClientInfo.ClientAssertionAudiences)} " +
                $"'{client.ClientAssertionAudiences}', which is not a set this server accepts: it holds " +
                $"{nameof(ClientAssertionAudiences.Issuer)} and may add " +
                $"{nameof(ClientAssertionAudiences.TokenEndpoint)} and " +
                $"{nameof(ClientAssertionAudiences.BackChannelAuthenticationEndpoint)}.")
            .ToList();

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Whether <paramref name="audiences"/> is unset or a set the server applies: the issuer identifier, alone or with
    /// the values that widen it, and nothing the enumeration does not define.
    /// </summary>
    internal static bool IsAccepted(ClientAssertionAudiences? audiences)
        => audiences is not { } set || set.HasFlag(ClientAssertionAudiences.Issuer) && (set & ~Defined) == 0;

    /// <summary>
    /// Every value the enumeration defines, so a number configuration binds beyond them is told apart.
    /// </summary>
    private const ClientAssertionAudiences Defined =
        ClientAssertionAudiences.Issuer |
        ClientAssertionAudiences.TokenEndpoint |
        ClientAssertionAudiences.BackChannelAuthenticationEndpoint;
}
