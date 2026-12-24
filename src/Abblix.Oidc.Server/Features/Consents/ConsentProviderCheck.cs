// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Consents;

/// <summary>
/// Warns of a host that chose neither its own <see cref="IUserConsentsProvider"/> nor
/// <see cref="ConsentsServiceCollectionExtensions.AddConsentGrantedForEveryClient"/>, once, as the options are
/// validated again for every request scope.
/// </summary>
/// <param name="logger">Records the missing choice.</param>
/// <param name="chosen">Whether the host made the choice.</param>
internal sealed partial class ConsentProviderCheck(ILogger<ConsentProviderCheck> logger, bool chosen)
	: IValidateOptions<OidcOptions>
{
	private int _settled = chosen ? 1 : 0;

	/// <inheritdoc />
	public ValidateOptionsResult Validate(string? name, OidcOptions options)
	{
		if (Interlocked.Exchange(ref _settled, 1) == 0)
			LogNotChosen(nameof(IUserConsentsProvider),
				nameof(ConsentsServiceCollectionExtensions.AddConsentGrantedForEveryClient));

		return ValidateOptionsResult.Success;
	}
}
