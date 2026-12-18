// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class UserCodeValidatorTests
{
    private readonly Mock<IOptions<OidcOptions>> _options;
    private readonly OidcOptions _oidcOptions;
    private readonly UserCodeValidator _validator;

    public UserCodeValidatorTests()
    {
        _options = new Mock<IOptions<OidcOptions>>(MockBehavior.Strict);
        _oidcOptions = new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UserCodeParameterSupported = false
            }
        };

        _options.Setup(o => o.Value).Returns(_oidcOptions);
        _validator = new UserCodeValidator(_options.Object);
    }

    private BackChannelAuthenticationValidationContext CreateContext(
        string? userCode = null,
        bool providerSupportsUserCode = false,
        bool clientRequiresUserCode = false)
    {
        _oidcOptions.BackChannelAuthentication.UserCodeParameterSupported = providerSupportsUserCode;

        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            UserCode = userCode
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        return new BackChannelAuthenticationValidationContext(request, clientRequest)
        {
            ClientInfo = new ClientInfo("test-client")
            {
                BackChannelUserCodeParameter = clientRequiresUserCode
            }
        };
    }

    [Fact]
    public async Task ValidateAsync_ProviderDoesNotSupportUserCode_ShouldReturnNull()
    {
        var context = CreateContext(
            userCode: null,
            providerSupportsUserCode: false,
            clientRequiresUserCode: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_ClientDoesNotRequireUserCode_ShouldReturnNull()
    {
        var context = CreateContext(
            userCode: null,
            providerSupportsUserCode: true,
            clientRequiresUserCode: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_NeitherSupportUserCode_ShouldReturnNull()
    {
        var context = CreateContext(
            userCode: null,
            providerSupportsUserCode: false,
            clientRequiresUserCode: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_UserCodeRequiredAndProvided_ShouldReturnNull()
    {
        var context = CreateContext(
            userCode: "ABC123",
            providerSupportsUserCode: true,
            clientRequiresUserCode: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_UserCodeRequiredButMissing_ShouldReturnMissingUserCode()
    {
        var context = CreateContext(
            userCode: null,
            providerSupportsUserCode: true,
            clientRequiresUserCode: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.MissingUserCode, result.Error);
        Assert.Equal("The UserCode parameter is missing.", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_UserCodeRequiredButEmpty_ShouldReturnMissingUserCode()
    {
        var context = CreateContext(
            userCode: string.Empty,
            providerSupportsUserCode: true,
            clientRequiresUserCode: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.MissingUserCode, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_UserCodeRequiredWithWhitespace_ShouldReturnNull()
    {
        var context = CreateContext(
            userCode: "   ",
            providerSupportsUserCode: true,
            clientRequiresUserCode: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_UserCodeNotRequiredButProvided_ShouldReturnNull()
    {
        var context = CreateContext(
            userCode: "ABC123",
            providerSupportsUserCode: false,
            clientRequiresUserCode: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S4144",
        Justification = "Same input/output covered from the client-requirement perspective; distinct test name documents the CIBA rule being verified.")]
    public async Task ValidateAsync_OnlyProviderSupports_ShouldNotRequire()
    {
        var context = CreateContext(
            userCode: null,
            providerSupportsUserCode: true,
            clientRequiresUserCode: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S4144",
        Justification = "Same input/output covered from the provider-support perspective; distinct test name documents the CIBA rule being verified.")]
    public async Task ValidateAsync_OnlyClientRequires_ShouldNotRequire()
    {
        var context = CreateContext(
            userCode: null,
            providerSupportsUserCode: false,
            clientRequiresUserCode: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }
}
