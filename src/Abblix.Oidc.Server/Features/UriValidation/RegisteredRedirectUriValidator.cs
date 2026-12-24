// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.UriValidation;

/// <summary>
/// Matches the redirect URI of an authorization request against one registered redirect URI as written
/// (<see cref="RedirectUriComparison"/>).
/// </summary>
/// <remarks>
/// Only <see cref="UriValidatorFactory.CreateForRedirectUris"/> creates it.
/// </remarks>
/// <param name="registered">The registered redirect URI to match against.</param>
internal sealed class RegisteredRedirectUriValidator(Uri registered) : IUriValidator
{
	/// <summary>
	/// Validates the specified URI against the registered one.
	/// </summary>
	/// <param name="uri">The URI to validate.</param>
	/// <returns><c>true</c> if the URI is written as the registered one is.</returns>
	public bool IsValid(Uri uri)
		=> uri.IsAbsoluteUri && RedirectUriComparison.AreIdentical(registered, uri);
}
