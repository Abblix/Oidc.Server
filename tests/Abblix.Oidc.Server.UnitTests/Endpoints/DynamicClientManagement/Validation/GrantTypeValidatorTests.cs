// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class GrantTypeValidatorTests
{
    private readonly GrantTypeValidator _validator = new();

    private ClientRegistrationValidationContext CreateContext(
        string[][] responseTypes,
        string[] grantTypes)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = responseTypes,
            GrantTypes = grantTypes
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithDefaultCodeFlow_ShouldReturnNull()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code]],
            grantTypes: [GrantTypes.AuthorizationCode]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithImplicitTokenFlow_ShouldReturnNull()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Token]],
            grantTypes: [GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithImplicitIdTokenFlow_ShouldReturnNull()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.IdToken]],
            grantTypes: [GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithHybridFlow_ShouldRequireBothGrantTypes()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code, ResponseTypes.IdToken]],
            grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCodeResponseButNoAuthCodeGrant_ShouldReturnError()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code]],
            grantTypes: [GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.AuthorizationCode, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithTokenResponseButNoImplicitGrant_ShouldReturnError()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Token]],
            grantTypes: [GrantTypes.AuthorizationCode]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithIdTokenResponseButNoImplicitGrant_ShouldReturnError()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.IdToken]],
            grantTypes: [GrantTypes.AuthorizationCode]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithHybridFlowMissingAuthCodeGrant_ShouldReturnError()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code, ResponseTypes.IdToken]],
            grantTypes: [GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.AuthorizationCode, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithHybridFlowMissingImplicitGrant_ShouldReturnError()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code, ResponseTypes.Token]],
            grantTypes: [GrantTypes.AuthorizationCode]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithHybridFlowMissingBothGrants_ShouldReturnError()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code, ResponseTypes.IdToken]],
            grantTypes: []);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.AuthorizationCode, result.ErrorDescription);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithAdditionalGrantTypes_ShouldReturnNull()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code]],
            grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.Ciba]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleResponseTypes_ShouldRequireAllNecessaryGrants()
    {
        var context = CreateContext(
            responseTypes:
            [
                [ResponseTypes.Code],
                [ResponseTypes.Token],
                [ResponseTypes.IdToken]
            ],
            grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleMissingGrants_ShouldListAll()
    {
        var context = CreateContext(
            responseTypes:
            [
                [ResponseTypes.Code],
                [ResponseTypes.Token]
            ],
            grantTypes: []);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains(GrantTypes.AuthorizationCode, result.ErrorDescription);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithComplexHybridFlow_ShouldRequireBothGrants()
    {
        var context = CreateContext(
            responseTypes: [[ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token]],
            grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Implicit]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 7591 section 2.1 with OpenID Connect DCR 1.0 section 2: authorization_code needs a code response type,
    // and implicit a token or id_token one.
    [Theory]
    [InlineData(new[] { GrantTypes.AuthorizationCode }, new string[0], GrantTypes.AuthorizationCode)]
    [InlineData(new[] { GrantTypes.Implicit }, new string[0], GrantTypes.Implicit)]
    [InlineData(new[] { GrantTypes.AuthorizationCode, GrantTypes.Implicit }, new[] { ResponseTypes.Code }, GrantTypes.Implicit)]
    [InlineData(new[] { GrantTypes.AuthorizationCode }, new[] { ResponseTypes.None }, GrantTypes.AuthorizationCode)]
    public async Task GrantTypeWithoutItsResponseType_IsInvalidClientMetadata(
        string[] grantTypes, string[] responseTypes, string unmatched)
    {
        var context = CreateContext(
            responseTypes: [.. responseTypes.Select(responseType => new[] { responseType })],
            grantTypes: grantTypes);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(unmatched, result.ErrorDescription);
    }

    // The control: no response type pairs with the grants a client uses at the token endpoint alone.
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.Ciba)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.JwtBearer)]
    public async Task GrantTypeWithNoResponseType_NeedsNone(string grantType)
    {
        var context = CreateContext(responseTypes: [], grantTypes: [grantType]);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }
}
