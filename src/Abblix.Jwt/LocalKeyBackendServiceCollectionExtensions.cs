// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.DependencyInjection;
using Abblix.Jwt.Encryption;
using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Jwt;

/// <summary>
/// Registers the in-process backends of the signing and key-recovery seams.
/// </summary>
internal static class LocalKeyBackendServiceCollectionExtensions
{
    /// <summary>
    /// Places <see cref="LocalKeySigner"/> and <see cref="LocalKeyDecryptor"/> in their families, where each owns
    /// the keys that carry their private material.
    /// </summary>
    internal static IServiceCollection AddLocalKeyBackends(this IServiceCollection services)
    {
        // Placed through the family cursor, not TryAddEnumerable: AddJsonWebTokens runs more than once, and once the
        // family is composed (keyed) a plain duplicate would silently win the resolve.
        services.Decompose<IDataSigner>().AddLast(ServiceDescriptor.Singleton<IDataSigner, LocalKeySigner>());

        // Composed the same way as signing. Encryption uses only the public half or a local secret, so there is no
        // encryptor seam.
        services.Decompose<IContentKeyDecryptor>()
            .AddLast(ServiceDescriptor.Singleton<IContentKeyDecryptor, LocalKeyDecryptor>());

        return services;
    }
}
