// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Common.Configuration;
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

public class SigningAlgorithmsValidatorTests
{
    private readonly Mock<IJwtAlgorithmsProvider> _jwtAlgorithms;
    private readonly SigningAlgorithmsValidator _validator;

    public SigningAlgorithmsValidatorTests()
    {
        _jwtAlgorithms = new Mock<IJwtAlgorithmsProvider>(MockBehavior.Strict);
        _validator = new SigningAlgorithmsValidator(_jwtAlgorithms.Object, DefaultOidcOptions.Monitor());
    }

    // A client_secret_jwt client signs with the secret it is issued, so an HS algorithm is accepted only where a
    // secret of the server's length keys it (RFC 7518 section 3.2)
    [Theory]
    [InlineData(32, SigningAlgorithms.HS256, true)]
    [InlineData(32, SigningAlgorithms.HS512, false)]
    [InlineData(64, SigningAlgorithms.HS512, true)]
    [InlineData(32, SigningAlgorithms.RS256, true)]
    public async Task AnHsAlgorithm_IsAcceptedOnlyWhereTheIssuedSecretKeysIt(int length, string algorithm, bool accepted)
    {
        _jwtAlgorithms.Setup(a => a.TokenEndpointAuthSigningAlgValuesSupported).Returns(
            [SigningAlgorithms.RS256, SigningAlgorithms.HS256, SigningAlgorithms.HS384, SigningAlgorithms.HS512]);
        var validator = new SigningAlgorithmsValidator(
            _jwtAlgorithms.Object,
            Mock.Of<IOptionsMonitor<OidcOptions>>(m => m.CurrentValue == new OidcOptions
            {
                NewClientOptions = new NewClientOptions { ClientSecret = new ClientSecretOptions { Length = length } },
            }));

        var result = await validator.ValidateAsync(
            SingleIssuer.Tenant, CreateContext(tokenEndpointAuthSigningAlg: algorithm));

        Assert.Equal(accepted, result is null);
    }

    private ClientRegistrationValidationContext CreateContext(
        string? requestObjectSigningAlg = null,
        string? backChannelAuthSigningAlg = null,
        string? tokenEndpointAuthSigningAlg = null)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            RequestObjectSigningAlg = requestObjectSigningAlg,
            BackChannelAuthenticationRequestSigningAlg = backChannelAuthSigningAlg,
            TokenEndpointAuthSigningAlg = tokenEndpointAuthSigningAlg
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoAlgorithms_ShouldReturnNull()
    {
        var context = CreateContext();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedRequestObjectAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(requestObjectSigningAlg: SigningAlgorithms.RS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedRequestObjectAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(requestObjectSigningAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("request_object_signing_alg", result.ErrorDescription);
        Assert.Contains("not supported", result.ErrorDescription);
    }

    // OpenID Connect Core 1.0 section 6.1 allows unsigned request objects, so none is accepted where advertised
    [Fact]
    public async Task ValidateAsync_WithNoneRequestObjectAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.None, SigningAlgorithms.RS256]);

        var context = CreateContext(requestObjectSigningAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoneRequestObjectAlgNotSupported_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(requestObjectSigningAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedBackChannelAuthAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(p => p.BackChannelAuthenticationRequestSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(backChannelAuthSigningAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedBackChannelAuthAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.BackChannelAuthenticationRequestSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(backChannelAuthSigningAlg: SigningAlgorithms.PS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("backchannel_authentication_request_signing_alg", result.ErrorDescription);
    }

    // CIBA Core section 7.1.1: none is not a valid backchannel_authentication_request_signing_alg
    [Fact]
    public async Task ValidateAsync_WithNoneBackChannelAuthAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.BackChannelAuthenticationRequestSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(backChannelAuthSigningAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("backchannel_authentication_request_signing_alg", result.ErrorDescription);
    }

    // CIBA Core section 7.1.1 requires an asymmetric signature, so HS* is rejected
    [Fact]
    public async Task ValidateAsync_WithHmacBackChannelAuthAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.BackChannelAuthenticationRequestSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(backChannelAuthSigningAlg: SigningAlgorithms.HS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("backchannel_authentication_request_signing_alg", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedTokenEndpointAuthAlg_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(p => p.TokenEndpointAuthSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(tokenEndpointAuthSigningAlg: SigningAlgorithms.RS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedTokenEndpointAuthAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.TokenEndpointAuthSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(tokenEndpointAuthSigningAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("token_endpoint_auth_signing_alg", result.ErrorDescription);
    }

    // RFC 8414 section 2, OIDC Discovery 1.0 section 3: none is not a valid token_endpoint_auth_signing_alg
    [Fact]
    public async Task ValidateAsync_WithNoneTokenEndpointAuthAlg_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.TokenEndpointAuthSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.HS256]);

        var context = CreateContext(tokenEndpointAuthSigningAlg: SigningAlgorithms.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("token_endpoint_auth_signing_alg", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithAllSupportedAlgorithms_ShouldReturnNull()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256, SigningAlgorithms.PS256]);
        _jwtAlgorithms
            .Setup(p => p.BackChannelAuthenticationRequestSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256, SigningAlgorithms.PS256]);
        _jwtAlgorithms
            .Setup(p => p.TokenEndpointAuthSigningAlgValuesSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256, SigningAlgorithms.PS256]);

        var context = CreateContext(
            requestObjectSigningAlg: SigningAlgorithms.RS256,
            backChannelAuthSigningAlg: SigningAlgorithms.ES256,
            tokenEndpointAuthSigningAlg: SigningAlgorithms.PS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithFirstAlgUnsupported_ShouldReturnErrorForFirst()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.ES256]);

        var context = CreateContext(
            requestObjectSigningAlg: SigningAlgorithms.RS256,
            backChannelAuthSigningAlg: SigningAlgorithms.ES256,
            tokenEndpointAuthSigningAlg: SigningAlgorithms.ES256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("request_object_signing_alg", result.ErrorDescription);
    }

    // JOSE algorithm names are case-sensitive
    [Fact]
    public async Task ValidateAsync_WithDifferentCase_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns(["RS256"]);

        var context = CreateContext(requestObjectSigningAlg: "rs256");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleSupportedAlgs_ShouldValidateCorrectly()
    {
        string[] asymmetric =
        [
            SigningAlgorithms.RS256, SigningAlgorithms.RS384, SigningAlgorithms.RS512,
            SigningAlgorithms.ES256, SigningAlgorithms.ES384, SigningAlgorithms.ES512,
            SigningAlgorithms.PS256, SigningAlgorithms.PS384, SigningAlgorithms.PS512
        ];
        _jwtAlgorithms.Setup(p => p.SigningAlgorithmsSupported).Returns(asymmetric);
        _jwtAlgorithms.Setup(p => p.BackChannelAuthenticationRequestSigningAlgValuesSupported).Returns(asymmetric);
        _jwtAlgorithms.Setup(p => p.TokenEndpointAuthSigningAlgValuesSupported).Returns(asymmetric);

        var context = CreateContext(
            requestObjectSigningAlg: SigningAlgorithms.PS512,
            backChannelAuthSigningAlg: SigningAlgorithms.ES384,
            tokenEndpointAuthSigningAlg: SigningAlgorithms.RS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomAlgorithm_ShouldReturnError()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(requestObjectSigningAlg: "custom-alg-2024");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCheckJwtAlgorithms()
    {
        _jwtAlgorithms
            .Setup(p => p.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(requestObjectSigningAlg: SigningAlgorithms.RS256);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _jwtAlgorithms.Verify(p => p.SigningAlgorithmsSupported, Times.Once);
    }
}
