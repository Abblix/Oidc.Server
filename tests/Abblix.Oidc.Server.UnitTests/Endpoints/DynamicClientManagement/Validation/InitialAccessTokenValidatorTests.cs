// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net.Http.Headers;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Unit tests for <see cref="InitialAccessTokenValidator"/> verifying initial access token
/// validation per RFC 7591 Section 3 and RFC 6750 Bearer Token Usage.
/// </summary>
public class InitialAccessTokenValidatorTests
{
    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator;
    private readonly Mock<IInitialAccessTokenRevocationProvider> _revocationProvider;
    private readonly OidcOptions _options;
    private readonly InitialAccessTokenValidator _validator;

    public InitialAccessTokenValidatorTests()
    {
        _jwtValidator = HostJwtValidator.Create();
        _revocationProvider = new Mock<IInitialAccessTokenRevocationProvider>(MockBehavior.Strict);
        _options = new OidcOptions { RequireInitialAccessToken = true };

        var optionsMonitor = new Mock<IOptionsMonitor<OidcOptions>>();
        optionsMonitor.Setup(m => m.CurrentValue).Returns(() => _options);

        _validator = new InitialAccessTokenValidator(
            _jwtValidator.Object,
            _revocationProvider.Object,
            optionsMonitor.Object);
    }

    private static ClientRegistrationValidationContext CreateContext(
        AuthenticationHeaderValue? authHeader = null,
        DynamicClientOperation operation = DynamicClientOperation.Register)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            AuthorizationHeader = authHeader,
        };

        return new ClientRegistrationValidationContext(request) { Operation = operation };
    }

    private static JsonWebToken CreateValidToken(string tokenType = JwtTypes.InitialAccessToken, string? subject = "registration-portal")
    {
        var token = new JsonWebToken();
        token.Header.Type = tokenType;
        token.Payload.Subject = subject;
        return token;
    }

    [Fact]
    public async Task ValidateAsync_WhenFeatureDisabled_ShouldSkip()
    {
        _options.RequireInitialAccessToken = false;
        var context = CreateContext();

        var result = await _validator.ValidateAsync(context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WhenUpdateOperation_ShouldSkip()
    {
        var context = CreateContext(operation: DynamicClientOperation.Update);

        var result = await _validator.ValidateAsync(context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoAuthorizationHeader_ShouldReturnInvalidToken()
    {
        var context = CreateContext(authHeader: null);

        var result = await _validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidToken, result.Error);
        Assert.Contains("Authorization", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithWrongScheme_ShouldReturnInvalidToken()
    {
        var context = CreateContext(new AuthenticationHeaderValue("Basic", "credentials"));

        var result = await _validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidToken, result.Error);
        Assert.Contains("Basic", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnInvalidToken()
    {
        var context = CreateContext(new AuthenticationHeaderValue(TokenTypes.Bearer, "bad-jwt"));

        _jwtValidator
            .Setup(v => v.ValidateAsync("bad-jwt", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token is expired"));

        var result = await _validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidToken, result.Error);
        Assert.Contains("expired", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithWrongTokenType_ShouldReturnInvalidToken()
    {
        var context = CreateContext(new AuthenticationHeaderValue(TokenTypes.Bearer, "jwt-token"));
        var token = CreateValidToken(tokenType: JsonWebTokenTypes.AccessToken);

        _jwtValidator
            .Setup(v => v.ValidateAsync("jwt-token", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidToken, result.Error);
    }

    // RFC 7515 section 4.1.9: the short and the long form of a media type name one type.
    [Fact]
    public async Task ValidateAsync_WithTheLongFormOfTheTokenType_ShouldSucceed()
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync("jwt-token", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidToken(tokenType: "application/" + JwtTypes.InitialAccessToken));
        _revocationProvider.Setup(p => p.IsRevokedAsync("registration-portal")).ReturnsAsync(false);

        var result = await _validator.ValidateAsync(
            CreateContext(new AuthenticationHeaderValue(TokenTypes.Bearer, "jwt-token")));

        Assert.Null(result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ValidateAsync_WithMissingSubject_ShouldReturnInvalidToken(string? subject)
    {
        var context = CreateContext(new AuthenticationHeaderValue(TokenTypes.Bearer, "jwt-token"));
        var token = CreateValidToken(subject: subject);

        _jwtValidator
            .Setup(v => v.ValidateAsync("jwt-token", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidToken, result.Error);
        Assert.Contains("subject", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithRevokedToken_ShouldReturnInvalidToken()
    {
        var context = CreateContext(new AuthenticationHeaderValue(TokenTypes.Bearer, "jwt-token"));
        var token = CreateValidToken();

        _jwtValidator
            .Setup(v => v.ValidateAsync("jwt-token", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        _revocationProvider
            .Setup(r => r.IsRevokedAsync("registration-portal"))
            .ReturnsAsync(true);

        var result = await _validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidToken, result.Error);
        Assert.Contains("revoked", result.ErrorDescription);
    }

    /// <summary>
    /// RFC 9110 section 11.1 identifies the scheme by a case-insensitive token, so the scheme in any case carries
    /// the same token.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_WithValidToken_ShouldReturnNull(bool schemeInLowerCase)
    {
        var scheme = schemeInLowerCase ? TokenTypes.Bearer.ToLowerInvariant() : TokenTypes.Bearer;
        var context = CreateContext(new AuthenticationHeaderValue(scheme, "valid-jwt"));
        var token = CreateValidToken();

        _jwtValidator
            .Setup(v => v.ValidateAsync("valid-jwt", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        _revocationProvider
            .Setup(r => r.IsRevokedAsync("registration-portal"))
            .ReturnsAsync(false);

        var result = await _validator.ValidateAsync(context);

        Assert.Null(result);
    }

    /// <summary>
    /// The audience is required and checked like any other token this server issues for itself. It names the
    /// issuer, and the shared validator accepts exactly that - so there is nothing left to exempt.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldRequireAndValidateAudience()
    {
        var context = CreateContext(new AuthenticationHeaderValue(TokenTypes.Bearer, "jwt-token"));
        var token = CreateValidToken();

        ValidationOptions? capturedOptions = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync("jwt-token", It.IsAny<ValidationOptions>()))
            .Callback(new Action<string, ValidationOptions>((_, opts) => capturedOptions = opts))
            .ReturnsAsync(token);

        _revocationProvider
            .Setup(r => r.IsRevokedAsync("registration-portal"))
            .ReturnsAsync(false);

        await _validator.ValidateAsync(context);

        Assert.NotNull(capturedOptions);

        // Both halves of the pair stay on: the claim has to be there (RequireAudience) and has to name this
        // server (ValidateAudience).
        Assert.Equal(ValidationOptions.Default, capturedOptions);
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.RequireAudience));
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.ValidateAudience));
    }
}
