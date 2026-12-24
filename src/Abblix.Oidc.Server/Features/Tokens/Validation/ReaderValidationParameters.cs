// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.Tokens.Revocation;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Validation parameters that also say who reads what is recorded about the token.
/// </summary>
internal sealed record ReaderValidationParameters : ValidationParameters
{
	/// <summary>
	/// What the caller itself asks of the records once it has decided that the token is one it acts on, so nothing
	/// reading the same records is to read them here. Null where the caller leaves the records to the validator.
	/// </summary>
	public TokenStatusCheck? RecordsReadBy { get; init; }
}
