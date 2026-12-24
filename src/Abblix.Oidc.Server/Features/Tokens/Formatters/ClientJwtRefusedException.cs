// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.Tokens.Formatters;

/// <summary>
/// Carries a <see cref="ClientJwtRefusal"/> from <see cref="IClientJwtFormatter"/> to the endpoint that answers it in
/// its own protocol.
/// </summary>
/// <param name="refusal">Why the JWT is not issued, and the error the client is answered with.</param>
public sealed class ClientJwtRefusedException(ClientJwtRefusal refusal)
    : InvalidOperationException(refusal.ErrorDescription)
{
    /// <summary>
    /// Why the JWT is not issued, and the error the client is answered with.
    /// </summary>
    public ClientJwtRefusal Refusal { get; } = refusal;
}
