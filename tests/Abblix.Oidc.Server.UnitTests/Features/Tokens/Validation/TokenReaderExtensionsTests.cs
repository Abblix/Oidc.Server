// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

/// <summary>
/// Unit tests for <see cref="TokenReaderExtensions"/>: a reader's refusal holds whichever validator is registered.
/// </summary>
public class TokenReaderExtensionsTests
{
    private const string Jwt = "opaque.jwt";

    private static readonly JwtValidationError Refusal = new(JwtError.InvalidTokenType, "not taken here");
    private static readonly JwtValidationError OwnVerdict = new(JwtError.TokenRevoked, "refused by the host");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidatorOfTheHost_IsAskedBeforeTheReader(bool accepts)
    {
        Result<JsonWebToken, JwtValidationError> verdict = accepts ? new JsonWebToken() : OwnVerdict;
        var validator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);
        validator.Setup(v => v.ValidateAsync(Jwt, ValidationOptions.ValidateLifetime)).ReturnsAsync(verdict);

        var result = await validator.Object.ValidateAsync(Jwt, ValidationOptions.ValidateLifetime, _ => Refusal);

        Assert.Same(accepts ? Refusal : OwnVerdict, result.GetFailure());
    }

    [Fact]
    public async Task ValidatorDerivedFromTheLibrarys_KeepsItsOwnVerdict()
    {
        var result = await new DerivedValidator().ValidateAsync(Jwt, ValidationOptions.Default, _ => null);

        Assert.Same(OwnVerdict, result.GetFailure());
    }

    private sealed class DerivedValidator() : AuthServiceJwtValidator(
        Mock.Of<IJsonWebTokenValidator>(MockBehavior.Strict),
        Mock.Of<IIssuerProvider>(MockBehavior.Strict),
        Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict)), IAuthServiceJwtValidator
    {
        Task<Result<JsonWebToken, JwtValidationError>> IAuthServiceJwtValidator.ValidateAsync(
            string jwt, ValidationOptions options)
            => Task.FromResult<Result<JsonWebToken, JwtValidationError>>(OwnVerdict);
    }
}
