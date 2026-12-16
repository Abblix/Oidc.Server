// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

public static class ClientSecretJwtServices
{
    public static IServiceProvider With(
        ProfiledJwtValidator validator,
        TimeProvider clock,
        IServiceCollection? services = null,
        IClientSecretEncryptor? encryptor = null)
    {
        var clientJwtValidator = new ClientJwtValidator(
            NullLogger<ClientJwtValidator>.Instance,
            Mock.Of<IRequestInfoProvider>(),
            validator,
            Mock.Of<IClientKeysProvider>(),
            Mock.Of<IAuthServiceKeysProvider>(),
            clock,
            encryptor ?? Mock.Of<IClientSecretEncryptor>());

        return (services ?? new ServiceCollection())
            .AddSingleton<IClientJwtValidator>(clientJwtValidator)
            .BuildServiceProvider(validateScopes: true);
    }
}
