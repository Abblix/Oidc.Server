// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using Abblix.Oidc.Server.Features.Tokens;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Common.Configuration;

/// <summary>
/// Warns of a configured client whose <see cref="RefreshTokenOptions.AllowReuse"/> is not followed for every refresh
/// token, once per client, as the options are validated again for every request scope.
/// </summary>
/// <param name="logger">Records each such client.</param>
internal sealed partial class RefreshTokenReusePolicyCheck(ILogger<RefreshTokenReusePolicyCheck> logger)
	: IValidateOptions<OidcOptions>
{
	private readonly ConcurrentDictionary<string, bool> _warned = new(StringComparer.Ordinal);

	/// <inheritdoc />
	public ValidateOptionsResult Validate(string? name, OidcOptions options)
	{
		var notFollowed = (options.Clients ?? []).Where(RefreshTokenRotationPolicy.DeclaresReuseWithoutDPoP);
		foreach (var client in notFollowed.Where(client => _warned.TryAdd(client.ClientId, true)))
			LogReuseNotFollowed(client.ClientId);

		return ValidateOptionsResult.Success;
	}
}
