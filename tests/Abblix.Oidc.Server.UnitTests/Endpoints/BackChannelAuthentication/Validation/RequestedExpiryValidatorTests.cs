// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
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

public class RequestedExpiryValidatorTests
{
    private readonly Mock<IOptionsMonitor<OidcOptions>> _options;
    private readonly OidcOptions _oidcOptions;
    private readonly RequestedExpiryValidator _validator;

    public RequestedExpiryValidatorTests()
    {
        _options = new Mock<IOptionsMonitor<OidcOptions>>(MockBehavior.Strict);
        _oidcOptions = new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                DefaultExpiry = TimeSpan.FromMinutes(5),
                MaximumExpiry = TimeSpan.FromMinutes(30)
            }
        };

        _options.Setup(o => o.CurrentValue).Returns(_oidcOptions);
        _validator = new RequestedExpiryValidator(_options.Object);
    }

    private BackChannelAuthenticationValidationContext CreateContext(TimeSpan? requestedExpiry = null)
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            RequestedExpiry = requestedExpiry
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        return new BackChannelAuthenticationValidationContext(request, clientRequest)
        {
            ClientInfo = new ClientInfo("test-client")
        };
    }

    [Fact]
    public async Task ValidateAsync_WithNoRequestedExpiry_ShouldUseDefaultExpiry()
    {
        var context = CreateContext(requestedExpiry: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMinutes(5), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_WithValidRequestedExpiry_ShouldUseRequestedValue()
    {
        var requestedExpiry = TimeSpan.FromMinutes(10);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMinutes(10), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_WithRequestedExpiryAtMaximum_ShouldAccept()
    {
        var requestedExpiry = TimeSpan.FromMinutes(30);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMinutes(30), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_WithExcessiveRequestedExpiry_ShouldReturnInvalidRequest()
    {
        var requestedExpiry = TimeSpan.FromMinutes(31);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Equal("Requested expiry is too long", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithVeryShortExpiry_ShouldAccept()
    {
        var requestedExpiry = TimeSpan.FromSeconds(1);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromSeconds(1), context.ExpiresIn);
    }

    // CIBA Core 1.0 section 7.1: requested_expiry is a positive integer.
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task ValidateAsync_WithNonPositiveExpiry_ShouldReturnInvalidRequest(int seconds)
    {
        var context = CreateContext(TimeSpan.FromSeconds(seconds));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomDefaultExpiry_ShouldUseConfiguredDefault()
    {
        _oidcOptions.BackChannelAuthentication.DefaultExpiry = TimeSpan.FromMinutes(10);
        var context = CreateContext(requestedExpiry: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMinutes(10), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomMaximumExpiry_ShouldRespectConfiguredMaximum()
    {
        _oidcOptions.BackChannelAuthentication.MaximumExpiry = TimeSpan.FromHours(1);
        var requestedExpiry = TimeSpan.FromMinutes(45);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMinutes(45), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_ExceedingCustomMaximum_ShouldReturnError()
    {
        _oidcOptions.BackChannelAuthentication.MaximumExpiry = TimeSpan.FromMinutes(15);
        var requestedExpiry = TimeSpan.FromMinutes(20);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_AlwaysSetsExpiresInOnContext()
    {
        var context = CreateContext(requestedExpiry: TimeSpan.FromMinutes(15));

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotEqual(TimeSpan.Zero, context.ExpiresIn);
        Assert.Equal(TimeSpan.FromMinutes(15), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_WithMillisecondPrecision_ShouldPreserve()
    {
        var requestedExpiry = TimeSpan.FromMilliseconds(12345);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMilliseconds(12345), context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_WithLargeButValidExpiry_ShouldAccept()
    {
        _oidcOptions.BackChannelAuthentication.MaximumExpiry = TimeSpan.FromHours(24);
        var requestedExpiry = TimeSpan.FromHours(23).Add(TimeSpan.FromMinutes(59));
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(requestedExpiry, context.ExpiresIn);
    }

    [Fact]
    public async Task ValidateAsync_OneTickAboveMaximum_ShouldReturnError()
    {
        var maximumExpiry = TimeSpan.FromMinutes(30);
        _oidcOptions.BackChannelAuthentication.MaximumExpiry = maximumExpiry;
        var requestedExpiry = maximumExpiry.Add(TimeSpan.FromTicks(1));
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithTypicalProductionValues_ShouldWork()
    {
        var requestedExpiry = TimeSpan.FromMinutes(5);
        var context = CreateContext(requestedExpiry);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TimeSpan.FromMinutes(5), context.ExpiresIn);
    }
}
