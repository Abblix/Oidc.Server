// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Common.Configuration;

/// <summary>
/// Warns of a configured client whose <see cref="RefreshTokenOptions.AllowReuse"/> is not followed for every refresh
/// token.
/// </summary>
/// <remarks>
/// Reuse for a public client not requiring DPoP is served, but its tokens bound to no key rotate (RFC 9700 section
/// 2.2.2), so the host is told rather than left to believe they are reused. The options are validated again for every
/// request scope, so a client is warned of once, and again only after its setting stopped calling for it.
/// </remarks>
/// <param name="logger">Records each such client.</param>
public sealed partial class RefreshTokenReusePolicyCheck(ILogger<RefreshTokenReusePolicyCheck> logger)
	: IValidateOptions<OidcOptions>
{
	private readonly ConcurrentDictionary<string, bool> _warned = new(StringComparer.Ordinal);

	/// <inheritdoc />
	public ValidateOptionsResult Validate(string? name, OidcOptions options)
	{
		Warn(options.Clients ?? []);
		return ValidateOptionsResult.Success;
	}

	/// <summary>
	/// Warns once of each client that declares reuse without requiring DPoP, and forgets a client that stops declaring
	/// it, so declaring it again is warned of again.
	/// </summary>
	private void Warn(IEnumerable<ClientInfo> clients)
	{
		var notFollowed = clients
			.Where(RefreshTokenRotationPolicy.DeclaresReuseWithoutDPoP)
			.Select(client => client.ClientId)
			.ToHashSet(StringComparer.Ordinal);

		foreach (var gone in _warned.Keys.Where(clientId => !notFollowed.Contains(clientId)))
			_warned.TryRemove(gone, out _);

		foreach (var clientId in notFollowed.Where(clientId => _warned.TryAdd(clientId, true)))
			LogReuseNotFollowed(clientId);
	}
}
