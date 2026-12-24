// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.Tokens.Formatters;

/// <summary>
/// Thrown when a JWT for a client is to be encrypted under the key management algorithm the client registered, and the
/// client has no key that algorithm can encrypt to.
/// </summary>
/// <param name="clientId">The client the JWT is addressed to.</param>
/// <param name="keyManagementAlgorithm">The registered key management algorithm.</param>
public sealed class ClientEncryptionKeyNotFoundException(string clientId, string keyManagementAlgorithm)
    : Exception($"The client {clientId} has no key its registered {keyManagementAlgorithm} can encrypt to")
{
    /// <summary>
    /// The client the JWT is addressed to.
    /// </summary>
    public string ClientId { get; } = clientId;

    /// <summary>
    /// The registered key management algorithm.
    /// </summary>
    public string KeyManagementAlgorithm { get; } = keyManagementAlgorithm;
}
