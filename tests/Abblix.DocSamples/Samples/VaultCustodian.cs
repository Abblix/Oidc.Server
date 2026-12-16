// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt.Vault;
using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.DocSamples.Samples;

internal static class VaultCustodianSample
{
    internal static void Configure(IServiceCollection services, IConfiguration configuration)
    {
        // <sample>
        services
            .AddVaultCustodian(vault => configuration.GetSection("Vault").Bind(vault))
            .UseKeysInCustodian(new CustodianHeldKeys { SigningKeyName = "oidc-sign" });
        // </sample>
    }
}
