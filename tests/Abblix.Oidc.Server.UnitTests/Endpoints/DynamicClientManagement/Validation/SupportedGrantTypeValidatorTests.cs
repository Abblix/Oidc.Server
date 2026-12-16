// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class SupportedGrantTypeValidatorTests
{
    private static IGrantTypeInformer Informer(params string[] grantTypes) =>
        Mock.Of<IGrantTypeInformer>(i => i.GrantTypesSupported == (IEnumerable<string>)grantTypes);

    private static SupportedGrantTypeValidator Validator(params string[] supportedGrantTypes)
        => new([Informer(supportedGrantTypes)]);

    private static ClientRegistrationValidationContext Context(string[] grantTypes)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            GrantTypes = grantTypes,
        };
        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_DefaultServer_AcceptsAuthorizationCodeGrant()
    {
        var validator = Validator(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([GrantTypes.AuthorizationCode]));

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_ImplicitFlowDisabled_RejectsImplicitGrant()
    {
        var validator = Validator(GrantTypes.AuthorizationCode);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([GrantTypes.Implicit]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ImplicitFlowEnabled_AcceptsImplicitGrant()
    {
        var validator = Validator(GrantTypes.AuthorizationCode, GrantTypes.Implicit);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([GrantTypes.Implicit]));

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PasswordGrantNotEnabled_RejectsPasswordGrant()
    {
        var validator = Validator(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([GrantTypes.Password]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.Password, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_PasswordGrantEnabled_AcceptsPasswordGrant()
    {
        var validator = Validator(GrantTypes.AuthorizationCode, GrantTypes.Password);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([GrantTypes.Password]));

        Assert.Null(result);
    }

    // The informers' grant types are unioned, the aggregate discovery publishes
    [Fact]
    public async Task ValidateAsync_MultipleInformers_UnionedAndAccepted()
    {
        var validator = new SupportedGrantTypeValidator([
            Informer(GrantTypes.Implicit),
            Informer(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken),
        ]);

        var result = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            Context([GrantTypes.AuthorizationCode, GrantTypes.Implicit]));

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_MixedGrants_RejectsAndNamesUnsupported()
    {
        var validator = Validator(GrantTypes.AuthorizationCode);

        var result = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            Context([GrantTypes.AuthorizationCode, GrantTypes.Implicit]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(GrantTypes.Implicit, result.ErrorDescription);
        Assert.DoesNotContain(GrantTypes.AuthorizationCode, result.ErrorDescription);
    }

    // An empty grant_types passes: this validator judges server support only
    [Fact]
    public async Task ValidateAsync_EmptyGrantTypes_Passes()
    {
        var validator = Validator(GrantTypes.AuthorizationCode);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([]));

        Assert.Null(result);
    }
}
