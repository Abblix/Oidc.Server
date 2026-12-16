// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

public class RegistrationAccessTokenValidatorTests
{
    private const string ClientId = "client-1";
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;

    private static RegistrationAccessTokenValidator CreateValidator(JsonWebToken token)
    {
        var jwtValidator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);
        jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        return new RegistrationAccessTokenValidator(jwtValidator.Object, Mock.Of<IClientInfoProvider>());
    }

    private static JsonWebToken CreateToken(string? jti, string? subject = null, string? audience = null) => new()
    {
        Header = new JsonWebTokenHeader(new JsonObject
        {
            [JwtClaimTypes.Type] = JwtTypes.RegistrationAccessToken,
        }),
        Payload = new JsonWebTokenPayload(new JsonObject
        {
            [JwtClaimTypes.JwtId] = jti,
            [JwtClaimTypes.Subject] = subject ?? ClientId,
            [JwtClaimTypes.Audience] = audience ?? Issuer,
        }),
    };

    private static AuthenticationHeaderValue Bearer => new(TokenTypes.Bearer, "the.jwt.token");

    [Fact]
    public async Task AValidToken_AnswersWithItsJti()
    {
        var validator = CreateValidator(CreateToken("jti-current"));

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Bearer, ClientId);

        Assert.True(result.TryGetSuccess(out var tokenId));
        Assert.Equal("jti-current", tokenId);
    }

    // RFC 9110 section 11.1: the authentication scheme is case-insensitive.
    [Fact]
    public async Task AValidToken_UnderTheSchemeInAnotherCase_AnswersWithItsJti()
    {
        var validator = CreateValidator(CreateToken("jti-current"));
        var header = new AuthenticationHeaderValue(TokenTypes.Bearer.ToLowerInvariant(), "the.jwt.token");

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, header, ClientId);

        Assert.True(result.TryGetSuccess(out var tokenId));
        Assert.Equal("jti-current", tokenId);
    }

    // RFC 6750 section 3.1: a request that "lacks any authentication information" gets no error code, which the
    // marker tells the challenge builder.
    [Theory]
    [InlineData(null, null)]
    [InlineData(TokenTypes.Basic, "credentials")]
    [InlineData(TokenTypes.Basic, null)]
    public async Task ARequestLackingAuthentication_IsAnsweredWithTheMarker(string? scheme, string? credentials)
    {
        var validator = new RegistrationAccessTokenValidator(new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict).Object, Mock.Of<IClientInfoProvider>());
        var header = scheme is null ? null : new AuthenticationHeaderValue(scheme, credentials);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, header, ClientId);

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<MissingAuthenticationError>(error);
    }

    // RFC 6750 section 3.1: the Bearer scheme without a token is a malformed request, invalid_request.
    [Fact]
    public async Task TheBearerSchemeWithoutAToken_IsAnInvalidRequest()
    {
        var validator = new RegistrationAccessTokenValidator(new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict).Object, Mock.Of<IClientInfoProvider>());

        var result = await validator.ValidateAsync(
            SingleIssuer.Tenant, new AuthenticationHeaderValue(TokenTypes.Bearer), ClientId);

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<BearerRequestError>(error);
    }

    [Fact]
    public async Task ATokenWithoutAJti_IsRejected()
    {
        var validator = CreateValidator(CreateToken(jti: null));

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Bearer, ClientId);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
    }

    // The binding rests on the subject: the audience is the same on every registration access token.
    [Fact]
    public async Task ATokenIssuedForAnotherClient_IsRejected()
    {
        var validator = CreateValidator(CreateToken("jti-current"));

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Bearer, "client-2");

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task ATokenOfAnotherType_IsRejected()
    {
        var jwtValidator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);
        jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(),
                TokenTypesArg.Is(TokenTypePolicy.Exactly(JwtTypes.RegistrationAccessToken)),
                It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an access token"));

        var result = await new RegistrationAccessTokenValidator(jwtValidator.Object, Mock.Of<IClientInfoProvider>()).ValidateAsync(SingleIssuer.Tenant, Bearer, ClientId);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
    }

}
