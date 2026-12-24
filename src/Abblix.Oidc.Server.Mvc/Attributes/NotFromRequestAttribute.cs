// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace Abblix.Oidc.Server.Mvc.Attributes;

/// <summary>
/// Declares that a property of a bound model takes nothing from the request: it is neither bound nor described as a
/// parameter of the endpoint, which <see cref="BindNeverAttribute"/> alone leaves it.
/// </summary>
[AttributeUsage(AttributeTargets.Property)]
internal sealed class NotFromRequestAttribute()
	: BindingBehaviorAttribute(BindingBehavior.Never), IBindingSourceMetadata
{
	/// <inheritdoc />
	public BindingSource BindingSource => BindingSource.Special;
}
