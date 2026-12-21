// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class InitiateLoginUriValidatorTests
{
    private readonly InitiateLoginUriValidator _validator = new();

    private ClientRegistrationValidationContext CreateContext(Uri? initiateLoginUri)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            InitiateLoginUri = initiateLoginUri
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoInitiateLoginUri_ShouldReturnNull()
    {
        var context = CreateContext(initiateLoginUri: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithValidHttpsUri_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://example.com/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithHttpUri_ShouldReturnError()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("http://example.com/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("HTTPS", result.ErrorDescription);
        Assert.Contains("initiate_login_uri", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithRelativeUri_ShouldReturnError()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("/initiate-login", UriKind.Relative));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("absolute URI", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithQueryParameters_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://example.com/initiate-login?client_id=123"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // Unlike a redirect URI, initiate_login_uri is accepted with a fragment.
    [Fact]
    public async Task ValidateAsync_WithFragment_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://example.com/initiate-login#section"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomPort_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://example.com:8443/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSubdomain_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://auth.example.com/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPath_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://example.com/auth/v1/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithFtpScheme_ShouldReturnError()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("ftp://example.com/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("HTTPS", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithInternationalDomain_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://例え.jp/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithIPv4Address_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://192.168.1.1/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithIPv6Address_ShouldReturnNull()
    {
        var context = CreateContext(
            initiateLoginUri: new Uri("https://[2001:4860:4860::8888]/initiate-login"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }
}
