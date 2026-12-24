// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Moq;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

/// <summary>
/// A validator a host registered in place of the library's own, implementing only
/// <see cref="IAuthServiceJwtValidator.ValidateAsync(string, ValidationOptions)"/>.
/// </summary>
public static class HostJwtValidator
{
    public static Mock<IAuthServiceJwtValidator> Create()
    {
        var validator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);
        validator
            .Setup(v => v.ValidateAsync(
                It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .CallBase();
        return validator;
    }
}
