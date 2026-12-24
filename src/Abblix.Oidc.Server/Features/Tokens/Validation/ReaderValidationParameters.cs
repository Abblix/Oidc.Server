// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Validation parameters that also say which authentic tokens their reader takes, so that a token it does not take
/// is refused before anything recorded about the token is read or written.
/// </summary>
internal sealed record ReaderValidationParameters : ValidationParameters
{
	/// <summary>
	/// The reason the reader does not take a token found authentic, or null when it does.
	/// </summary>
	public Func<JsonWebToken, JwtValidationError?>? Refuse { get; init; }
}
