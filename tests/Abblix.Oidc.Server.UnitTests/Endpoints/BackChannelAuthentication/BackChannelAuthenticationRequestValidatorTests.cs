// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

public class BackChannelAuthenticationRequestValidatorTests
{
    private static readonly ClientInfo AuthenticatedClient = new("test-client");

    private readonly Mock<IBackChannelAuthenticationContextValidator> _contextValidator;
    private readonly BackChannelAuthenticationRequestValidator _validator;

    public BackChannelAuthenticationRequestValidatorTests()
    {
        _contextValidator = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        _validator = new BackChannelAuthenticationRequestValidator(_contextValidator.Object);
    }

    [Fact]
    public async Task ValidateAsync_WithValidRequest_ShouldReturnValidRequest()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHint = "user@example.com"
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.Scope = [new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>())];
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest);
        Assert.Same(request, validRequest.Model);
        Assert.Equal("test-client", validRequest.ClientInfo.ClientId);
        Assert.Equal(TimeSpan.FromMinutes(5), validRequest.ExpiresIn);
        Assert.Single(validRequest.Scope);
        Assert.Empty(validRequest.Resources);
    }

    [Fact]
    public async Task ValidateAsync_WithContextValidatorError_ShouldReturnError()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope]
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        var error = new OidcError(ErrorCodes.InvalidRequest, "No identity hint provided");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetFailure(out var actualError));
        Assert.Same(error, actualError);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallContextValidatorWithCorrectContext()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope, Scopes.Profile],
            LoginHint = "user@example.com",
            BindingMessage = "Test message"
        };

        var clientRequest = new ClientRequest
        {
            ClientId = "test-client",
            ClientSecret = "secret"
        };

        BackChannelAuthenticationValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                capturedContext = ctx;
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.Scope = [];
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.NotNull(capturedContext);
        Assert.Same(request, capturedContext.Request);
        Assert.Same(clientRequest, capturedContext.ClientRequest);
        Assert.Same(AuthenticatedClient, capturedContext.ClientInfo);
        Assert.Equal("test-client", capturedContext.ClientRequest.ClientId);
        Assert.Equal("secret", capturedContext.ClientRequest.ClientSecret);
    }

    [Fact]
    public async Task ValidateAsync_WithLoginHintToken_ShouldIncludeInValidRequest()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHintToken = "jwt-token"
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        var loginHintToken = new Jwt.JsonWebToken();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.LoginHintToken = loginHintToken;
                ctx.Scope = [];
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest.LoginHintToken);
        Assert.Same(loginHintToken, validRequest.LoginHintToken);
    }

    [Fact]
    public async Task ValidateAsync_WithIdTokenHint_ShouldIncludeInValidRequest()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            IdTokenHint = "id-token"
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        var idToken = new Jwt.JsonWebToken();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.IdToken = idToken;
                ctx.Scope = [];
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest.IdToken);
        Assert.Same(idToken, validRequest.IdToken);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleScopes_ShouldIncludeAllInValidRequest()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope, Scopes.Profile, Scopes.Email],
            LoginHint = "user@example.com"
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        var scopeDefinitions = new[]
        {
            new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()),
            new ScopeDefinition(Scopes.Profile, "name", "given_name", "family_name"),
            new ScopeDefinition(Scopes.Email, "email", "email_verified")
        };

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.Scope = scopeDefinitions;
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(3, validRequest.Scope.Length);
        Assert.Equal(TestConstants.DefaultScope, validRequest.Scope[0].Scope);
        Assert.Equal(Scopes.Profile, validRequest.Scope[1].Scope);
        Assert.Equal(Scopes.Email, validRequest.Scope[2].Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleResources_ShouldIncludeAllInValidRequest()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHint = "user@example.com",
            Resources = [new Uri("https://api1.example.com"), new Uri("https://api2.example.com")]
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        var resourceDefinitions = new[]
        {
            new ResourceDefinition(new Uri("https://api1.example.com"), new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>())),
            new ResourceDefinition(new Uri("https://api2.example.com"), new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()))
        };

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.Scope = [];
                ctx.Resources = resourceDefinitions;
            }))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(2, validRequest.Resources.Length);
        Assert.Equal(new Uri("https://api1.example.com"), validRequest.Resources[0].Resource);
        Assert.Equal(new Uri("https://api2.example.com"), validRequest.Resources[1].Resource);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomExpiry_ShouldIncludeInValidRequest()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHint = "user@example.com",
            RequestedExpiry = TimeSpan.FromSeconds(300)
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromSeconds(300);
                ctx.Scope = [];
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(TimeSpan.FromSeconds(300), validRequest.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallContextValidatorOnce()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHint = "user@example.com"
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) =>
            {
                ctx.ExpiresIn = TimeSpan.FromMinutes(5);
                ctx.Scope = [];
                ctx.Resources = [];
            }))
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

        _contextValidator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentErrorCodes_ShouldPropagateCorrectly()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope]
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        var testCases = new[]
        {
            ErrorCodes.InvalidRequest,
            ErrorCodes.InvalidScope,
            ErrorCodes.UnauthorizedClient,
            ErrorCodes.MissingUserCode,
            ErrorCodes.InvalidTarget
        };

        foreach (var errorCode in testCases)
        {
            var error = new OidcError(errorCode, $"Error: {errorCode}");

            _contextValidator
                .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
                .ReturnsAsync(error);

            var result = await _validator.ValidateAsync(SingleIssuer.Tenant, AuthenticatedClient, request, clientRequest);

            Assert.True(result.TryGetFailure(out var actualError));
            Assert.Equal(errorCode, actualError.Error);
            Assert.Equal($"Error: {errorCode}", actualError.ErrorDescription);

            _contextValidator.Reset();
        }
    }
}
