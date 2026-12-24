// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Carries the refusal of a granted <c>authorization_details</c> entry from <see cref="IConsentConstraintEnforcer"/>
/// to the authorization endpoint, which answers the client with it.
/// </summary>
/// <param name="refusal">The error the client is answered with.</param>
public sealed class GrantedAuthorizationDetailsRefusedException(OidcError refusal)
    : InvalidOperationException(refusal.ErrorDescription)
{
    /// <summary>
    /// The error the client is answered with.
    /// </summary>
    public OidcError Refusal { get; } = refusal;
}
