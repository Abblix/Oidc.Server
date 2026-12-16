// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Immutable;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// The suite's key rotation module expects a new key published beside the old one (OpenID Connect Core 1.0
// section 10.1.1), so minted keys go first, to sign with, and the earlier ones stay.
public sealed class RotatingSigningKeys(IAuthServiceKeysProvider inner) : IAuthServiceKeysProvider
{
    private static ImmutableArray<JsonWebKey> _minted = [];

    public static void Rotate()
        => ImmutableInterlocked.Update(
            ref _minted,
            minted => minted.Insert(0, JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)));

    public IAsyncEnumerable<JsonWebKey> GetEncryptionKeys(TenantDefinition tenant, bool includePrivateKeys = false)
        => inner.GetEncryptionKeys(tenant, includePrivateKeys);

    public async IAsyncEnumerable<JsonWebKey> GetSigningKeys(TenantDefinition tenant, bool includePrivateKeys = false)
    {
        foreach (var key in _minted)
            yield return key.Sanitize(includePrivateKeys);

        await foreach (var key in inner.GetSigningKeys(tenant, includePrivateKeys))
            yield return key;
    }
}
