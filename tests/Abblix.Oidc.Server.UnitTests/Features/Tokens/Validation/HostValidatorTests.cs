// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

/// <summary>
/// A validator a host registered in place of the library's decides wherever a token this server issued is read.
/// </summary>
public class HostValidatorTests
{
    private const string Token = "opaque.jwt";

    private readonly ClientInfo _client = new(TestConstants.DefaultClientId) { OfflineAccessAllowed = true };

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefreshTokenGrant_AsksIt(bool derived)
    {
        var (validator, asked) = CreateRefusing(derived);
        var handler = new RefreshTokenGrantHandler(validator, Mock.Of<IRefreshTokenService>(MockBehavior.Strict));

        var result = await handler.AuthorizeAsync(
            new TokenRequest { RefreshToken = Token }, _client, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidGrant, result.GetFailure().Error);
        Assert.Equal(1, asked());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Introspection_AsksIt(bool derived)
    {
        var (validator, asked) = CreateRefusing(derived);
        var introspection = new IntrospectionRequestValidator(
            NullLogger<IntrospectionRequestValidator>.Instance, Authenticator(), validator);

        var result = await introspection.ValidateAsync(new IntrospectionRequest { Token = Token }, new ClientRequest());

        Assert.Null(result.GetSuccess().Token);
        Assert.Equal(1, asked());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Revocation_AsksIt(bool derived)
    {
        var (validator, asked) = CreateRefusing(derived);
        var revocation = new RevocationRequestValidator(
            NullLogger<RevocationRequestValidator>.Instance, Authenticator(), validator);

        var result = await revocation.ValidateAsync(new RevocationRequest { Token = Token }, new ClientRequest());

        Assert.Null(result.GetSuccess().Token);
        Assert.Equal(1, asked());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefreshTokenExchange_AsksIt(bool derived)
    {
        var (validator, asked) = CreateRefusing(derived);
        var resolver = new RefreshTokenSubjectTokenResolver(
            validator,
            Mock.Of<IRefreshTokenService>(MockBehavior.Strict),
            Mock.Of<IClientInfoProvider>(MockBehavior.Strict));

        var result = await resolver.ResolveAsync(Token, CancellationToken.None);

        Assert.Equal(ErrorCodes.InvalidRequest, result.GetFailure().Error);
        Assert.Equal(1, asked());
    }

    private IClientAuthenticator Authenticator()
    {
        var authenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        authenticator.Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>())).ReturnsAsync(_client);
        return authenticator.Object;
    }

    /// <summary>
    /// A validator refusing every token, implementing the interface or derived from the library's own, and how many
    /// times it was asked.
    /// </summary>
    private static (IAuthServiceJwtValidator Validator, System.Func<int> Asked) CreateRefusing(bool derived)
    {
        if (derived)
        {
            var derivedValidator = new DerivedValidator();
            return (derivedValidator, () => derivedValidator.Asked);
        }

        var validator = HostJwtValidator.Create();
        var asked = 0;
        validator
            .Setup(v => v.ValidateAsync(Token, ServiceTokenValidation.AnyAudience))
            .Callback(() => asked++)
            .ReturnsAsync(Refusal);
        return (validator.Object, () => asked);
    }

    private static readonly JwtValidationError Refusal = new(JwtError.TokenRevoked, "refused by the host");

    private sealed class DerivedValidator() : AuthServiceJwtValidator(
        Mock.Of<IJsonWebTokenValidator>(MockBehavior.Strict),
        Mock.Of<IIssuerProvider>(MockBehavior.Strict),
        Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict)), IAuthServiceJwtValidator
    {
        public int Asked { get; private set; }

        Task<Result<JsonWebToken, JwtValidationError>> IAuthServiceJwtValidator.ValidateAsync(
            string jwt, ValidationOptions options)
        {
            Asked++;
            return Task.FromResult<Result<JsonWebToken, JwtValidationError>>(Refusal);
        }
    }
}
