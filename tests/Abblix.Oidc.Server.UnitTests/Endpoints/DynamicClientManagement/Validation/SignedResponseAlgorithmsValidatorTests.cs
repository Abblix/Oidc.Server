// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class SignedResponseAlgorithmsValidatorTests
{
    private readonly Mock<IJwtAlgorithmsProvider> _jwtAlgorithms;
    private readonly SignedResponseAlgorithmsValidator _validator;

    public SignedResponseAlgorithmsValidatorTests()
    {
        _jwtAlgorithms = new Mock<IJwtAlgorithmsProvider>(MockBehavior.Strict);
        _validator = new SignedResponseAlgorithmsValidator(_jwtAlgorithms.Object);
    }

    private ClientRegistrationValidationContext CreateContext(
        string? idTokenSignedResponseAlg = null,
        string? userInfoSignedResponseAlg = null,
        string? authorizationSignedResponseAlg = null,
        string? introspectionSignedResponseAlg = null)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            IdTokenSignedResponseAlg = idTokenSignedResponseAlg,
            UserInfoSignedResponseAlg = userInfoSignedResponseAlg,
            AuthorizationSignedResponseAlg = authorizationSignedResponseAlg,
            IntrospectionSignedResponseAlg = introspectionSignedResponseAlg
        };

        return new ClientRegistrationValidationContext(request);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2 allows id_token_signed_response_alg=none only where no
    // ID Token comes from the authorization endpoint, as an unsigned one could be altered in the browser
    [Fact]
    public async Task ValidateAsync_NoneIdTokenAlg_WithIdTokenResponseType_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.None]);

        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            IdTokenSignedResponseAlg = SigningAlgorithms.None,
            ResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken]],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // In the pure code flow the ID Token comes from the token endpoint over TLS, so none is acceptable
    [Fact]
    public async Task ValidateAsync_NoneIdTokenAlg_WithCodeOnlyResponseType_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.None]);

        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            IdTokenSignedResponseAlg = SigningAlgorithms.None,
            ResponseTypes = [[ResponseTypes.Code]],
        });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 9701 defines introspection_signed_response_alg
    [Fact]
    public async Task ValidateAsync_WithSupportedIntrospectionAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(introspectionSignedResponseAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedIntrospectionAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(introspectionSignedResponseAlg: SigningAlgorithms.PS384);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.IntrospectionSignedResponseAlg, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedAuthorizationAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(authorizationSignedResponseAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedAuthorizationAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(authorizationSignedResponseAlg: SigningAlgorithms.ES512);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.AuthorizationSignedResponseAlg, result.ErrorDescription);
    }

    // JARM section 3 forbids none for the authorization response, even when the server advertises it for UserInfo
    [Fact]
    public async Task ValidateAsync_WithNoneForAuthorizationAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.None, SigningAlgorithms.RS256]);

        var context = CreateContext(authorizationSignedResponseAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.AuthorizationSignedResponseAlg, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithNoAlgorithms_ShouldReturnNull()
    {
        var context = CreateContext();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedIdTokenAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(idTokenSignedResponseAlg: SigningAlgorithms.RS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedIdTokenAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(idTokenSignedResponseAlg: SigningAlgorithms.ES512);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.IdTokenSignedResponseAlg, result.ErrorDescription);
        Assert.Contains("not supported", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedUserInfoAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(userInfoSignedResponseAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedUserInfoAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(userInfoSignedResponseAlg: SigningAlgorithms.PS384);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.UserInfoSignedResponseAlg, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithBothSupportedAlgorithms_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(
            idTokenSignedResponseAlg: SigningAlgorithms.RS256,
            userInfoSignedResponseAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithIdTokenAlgUnsupported_ShouldReturnErrorForIdToken()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.ES256]);

        var context = CreateContext(
            idTokenSignedResponseAlg: SigningAlgorithms.RS256,
            userInfoSignedResponseAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains(ClientRegistrationRequest.Parameters.IdTokenSignedResponseAlg, result.ErrorDescription);
    }

    // JOSE algorithm names are case-sensitive
    [Fact]
    public async Task ValidateAsync_WithDifferentCase_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns(["RS256"]);

        var context = CreateContext(idTokenSignedResponseAlg: "rs256");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleSupportedAlgs_ShouldValidateCorrectly()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([
                SigningAlgorithms.RS256,
                SigningAlgorithms.RS384,
                SigningAlgorithms.RS512,
                SigningAlgorithms.ES256,
                SigningAlgorithms.ES384,
                SigningAlgorithms.ES512,
                SigningAlgorithms.PS256,
                SigningAlgorithms.PS384,
                SigningAlgorithms.PS512
            ]);

        var context = CreateContext(
            idTokenSignedResponseAlg: SigningAlgorithms.PS512,
            userInfoSignedResponseAlg: SigningAlgorithms.ES384);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomAlgorithm_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(idTokenSignedResponseAlg: "custom-signing-alg");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCheckJwtCreatorAlgorithms()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(idTokenSignedResponseAlg: SigningAlgorithms.RS256);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _jwtAlgorithms.Verify(c => c.SignedResponseAlgorithmsSupported, Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithNoneAlgorithmForUserInfo_ShouldValidate()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.None, SigningAlgorithms.RS256]);

        var context = CreateContext(userInfoSignedResponseAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoneAlgNotSupported_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(idTokenSignedResponseAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithSameAlgForBoth_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(c => c.SignedResponseAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(
            idTokenSignedResponseAlg: SigningAlgorithms.RS256,
            userInfoSignedResponseAlg: SigningAlgorithms.RS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }
}
