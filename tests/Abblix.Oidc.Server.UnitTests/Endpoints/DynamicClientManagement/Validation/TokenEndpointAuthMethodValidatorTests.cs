// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class TokenEndpointAuthMethodValidatorTests
{
    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly TokenEndpointAuthMethodValidator _validator;

    public TokenEndpointAuthMethodValidatorTests()
    {
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _validator = new TokenEndpointAuthMethodValidator(_clientAuthenticator.Object);
    }

    private ClientRegistrationValidationContext CreateContext(string? tokenEndpointAuthMethod)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            TokenEndpointAuthMethod = tokenEndpointAuthMethod!
        };

        return new ClientRegistrationValidationContext(request);
    }

    // A null method reads as the OpenID Connect Dynamic Client Registration default and is held to the supported
    // methods as a named one is
    [Fact]
    public async Task ValidateAsync_WithNoAuthMethod_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);
        var context = CreateContext(tokenEndpointAuthMethod: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyAuthMethod_ShouldReturnError()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);
        var context = CreateContext(tokenEndpointAuthMethod: string.Empty);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedMethod_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.ClientSecretPost]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.ClientSecretBasic);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedMethod_ShouldReturnError()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.PrivateKeyJwt);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("not supported", result.ErrorDescription);
        Assert.Contains(ClientAuthenticationMethods.PrivateKeyJwt, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentCase_ShouldReturnError()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);

        var context = CreateContext(tokenEndpointAuthMethod: "Client_Secret_Basic");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithClientSecretPost_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretPost]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.ClientSecretPost);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPrivateKeyJwt_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.PrivateKeyJwt]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.PrivateKeyJwt);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithClientSecretJwt_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretJwt]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.ClientSecretJwt);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoneMethod_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.None]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.None);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithMethodInMultipleSupportedMethods_ShouldReturnNull()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([
                ClientAuthenticationMethods.None,
                ClientAuthenticationMethods.ClientSecretBasic,
                ClientAuthenticationMethods.ClientSecretPost,
                ClientAuthenticationMethods.ClientSecretJwt,
                ClientAuthenticationMethods.PrivateKeyJwt
            ]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.ClientSecretPost);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomMethod_ShouldReturnError()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);

        var context = CreateContext(tokenEndpointAuthMethod: "custom_auth_method");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("custom_auth_method", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCheckClientAuthenticator()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);

        var context = CreateContext(tokenEndpointAuthMethod: ClientAuthenticationMethods.ClientSecretBasic);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _clientAuthenticator.Verify(a => a.ClientAuthenticationMethodsSupported, Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedMethod_ShouldIncludeMethodInError()
    {
        _clientAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.None]);

        var context = CreateContext(tokenEndpointAuthMethod: "unsupported_method");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("unsupported_method", result.ErrorDescription);
    }
}
