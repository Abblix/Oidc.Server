// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Moq;
using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

// RFC 9101 section 10.5: the require_signed_request_object client metadata.
public class SignedRequestObjectRequirementValidatorTests
{
    private readonly SignedRequestObjectRequirementValidator _validator = new();

    private static AuthorizationValidationContext CreateContext(
        bool requireSignedRequestObject,
        string? requestObject = null,
        Uri? pushedRequestUri = null)
    {
        var request = new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = TestConstants.DefaultRedirectUri,
            Scope = [Scopes.OpenId],
            Request = requestObject,
            PushedRequestUri = pushedRequestUri,
        };

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId)
            {
                RequireSignedRequestObject = requireSignedRequestObject,
            },
        };
    }

    [Fact]
    public async Task ValidateAsync_FlaggedClientWithPlainParameters_ReturnsError()
    {
        var context = CreateContext(requireSignedRequestObject: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_FlaggedClientWithRequestObject_Passes()
    {
        var context = CreateContext(requireSignedRequestObject: true, requestObject: "header.payload.signature");

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }

    // A pushed request already passed this validator at push time, so authorization must not reject it again.
    [Fact]
    public async Task ValidateAsync_FlaggedClientWithPushedRequest_Passes()
    {
        var context = CreateContext(
            requireSignedRequestObject: true,
            pushedRequestUri: new Uri("urn:ietf:params:oauth:request_uri:abc"));

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }

    // FAPI 1.0 Part 2 section 5.2.2 "shall require a JWS signed JWT request object", whether the client names
    // the profile or inherits it from the tenant.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_Fapi1AdvancedWithPlainParameters_ReturnsError(bool namedByTheClient)
    {
        var context = CreateContext(requireSignedRequestObject: false);
        var tenant = SingleIssuer.Tenant;
        if (namedByTheClient)
            context.ClientInfo.SecurityProfile = ClientSecurityProfile.Fapi1Advanced;
        else
            tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant();

        var result = await _validator.ValidateAsync(tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // Shows the refusal of plain parameters is about the missing request object.
    [Fact]
    public async Task ValidateAsync_Fapi1AdvancedWithRequestObject_Passes()
    {
        var context = CreateContext(requireSignedRequestObject: false, requestObject: "header.payload.signature");
        context.ClientInfo.SecurityProfile = ClientSecurityProfile.Fapi1Advanced;

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }

    [Fact]
    public async Task ValidateAsync_UnflaggedClientWithPlainParameters_Passes()
    {
        var context = CreateContext(requireSignedRequestObject: false);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }
}
