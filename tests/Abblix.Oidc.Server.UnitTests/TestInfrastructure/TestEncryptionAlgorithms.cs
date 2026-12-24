// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Jwt;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

public static class TestEncryptionAlgorithms
{
    // Those a host opts into (RSA1_5, PBES2) are included: a test's token creator narrows them by what it advertises
    public static EncryptionAlgorithmsProvider Every { get; } = With(services => services
        .AddRsaPkcs1KeyManagement()
        .AddPbes2KeyManagement());

    public static EncryptionAlgorithmsProvider With(Action<IServiceCollection> register)
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        register(services);
        return services.BuildServiceProvider().GetRequiredService<EncryptionAlgorithmsProvider>();
    }
}
