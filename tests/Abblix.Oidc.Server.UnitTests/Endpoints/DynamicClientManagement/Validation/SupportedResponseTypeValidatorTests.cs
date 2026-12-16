// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Configuration;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class SupportedResponseTypeValidatorTests
{
    private static IAuthorizationResponseBuilder Processor(string responseType) =>
        Mock.Of<IAuthorizationResponseBuilder>(p => p.ResponseType == responseType);

    private static IAuthorizationResponseBuilder[] CodeOnly =>
        [Processor(ResponseTypes.Code)];

    private static IAuthorizationResponseBuilder[] CodeTokenIdToken =>
    [
        Processor(ResponseTypes.Code),
        Processor(ResponseTypes.Token),
        Processor(ResponseTypes.IdToken),
    ];

    private static ClientRegistrationValidationContext Context(string[][] responseTypes)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = responseTypes,
        };
        return new ClientRegistrationValidationContext(request);
    }

    // FAPI 2.0 Message Signing section 5.3.3: "If omitted, the default is that the client may use any of the
    // response modes supported by the authorization server"
    [Theory]
    [InlineData(null, null)]
    [InlineData(new[] { ResponseModes.QueryJwt, ResponseModes.FormPost }, null)]
    [InlineData(new[] { ResponseModes.Jwt, "web_message" }, ErrorCodes.InvalidClientMetadata)]
    [InlineData(new string[0], ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_ResponseModes_AreThoseTheServerSupports(string[]? responseModes, string? expected)
    {
        var validator = Validator(CodeOnly);
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseModes = responseModes,
        });

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expected, result?.Error);
    }

    // A host may replace the metadata provider, and the modes are judged against the list it publishes
    [Theory]
    [InlineData(ResponseModes.QueryJwt, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ResponseModes.Query, null)]
    public async Task ValidateAsync_ResponseModes_AreThoseTheReplacedProviderPublishes(string responseMode, string? expected)
    {
        var metadata = Mock.Of<IAuthorizationMetadataProvider>(
            provider => provider.ResponseModesSupported == new[] { ResponseModes.Query });
        var validator = new SupportedResponseTypeValidator(CodeOnly, metadata);
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseModes = [responseMode],
        });

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expected, result?.Error);
    }

    private static SupportedResponseTypeValidator Validator(IAuthorizationResponseBuilder[] processors)
        => new(processors, new AuthorizationMetadataProvider(processors));

    [Fact]
    public async Task ValidateAsync_CodeOnlyServer_AcceptsCodeRegistration()
    {
        var validator = Validator(CodeOnly);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([[ResponseTypes.Code]]));

        Assert.Null(result);
    }

    [Theory]
    [InlineData(ResponseTypes.Token)]
    [InlineData(ResponseTypes.IdToken)]
    public async Task ValidateAsync_CodeOnlyServer_RejectsImplicitResponseType(string unsupportedPart)
    {
        var validator = Validator(CodeOnly);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([[unsupportedPart]]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(unsupportedPart, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_CodeOnlyServer_RejectsHybridContainingUnsupportedPart()
    {
        var validator = Validator(CodeOnly);

        var result = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            Context([[ResponseTypes.Code, ResponseTypes.IdToken]]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ResponseTypes.IdToken, result.ErrorDescription);
    }

    [Theory]
    [InlineData(ResponseTypes.Code)]
    [InlineData(ResponseTypes.Token)]
    [InlineData(ResponseTypes.IdToken)]
    public async Task ValidateAsync_FullServer_AcceptsAnySingleResponseType(string responseType)
    {
        var validator = Validator(CodeTokenIdToken);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([[responseType]]));

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_CodeOnlyServer_RejectsMultiCombinationContainingUnsupported()
    {
        var validator = Validator(CodeOnly);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([
            [ResponseTypes.Code],
            [ResponseTypes.Token],
        ]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ResponseTypes.Token, result.ErrorDescription);
    }

    // An empty combination would register as one no authorization request can match
    [Fact]
    public async Task ValidateAsync_EmptyResponseType_IsRefusedAsInvalidClientMetadata()
    {
        var validator = Validator(CodeTokenIdToken);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([[ResponseTypes.Code], []]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // An empty response_types passes: this validator judges server support only
    [Fact]
    public async Task ValidateAsync_EmptyResponseTypes_Passes()
    {
        var validator = Validator(CodeTokenIdToken);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, Context([]));

        Assert.Null(result);
    }

    // PKCE protects only the code, so a native app registers no response type without a code or with a token
    // (RFC 8252 section 8.2, RFC 9700 section 2.1.2), while a web client keeps the implicit flow
    [Theory]
    [InlineData(ApplicationTypes.Native, ErrorCodes.InvalidClientMetadata, ResponseTypes.Token)]
    [InlineData(ApplicationTypes.Native, ErrorCodes.InvalidClientMetadata, ResponseTypes.IdToken)]
    [InlineData(ApplicationTypes.Native, ErrorCodes.InvalidClientMetadata, ResponseTypes.Code, ResponseTypes.Token)]
    [InlineData(ApplicationTypes.Native, ErrorCodes.InvalidClientMetadata, ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token)]
    [InlineData(ApplicationTypes.Native, null, ResponseTypes.Code, ResponseTypes.IdToken)]
    [InlineData(ApplicationTypes.Web, null, ResponseTypes.IdToken, ResponseTypes.Token)]
    public async Task ValidateAsync_ANativeApp_RegistersOnlyResponseTypesWithACode(
        string applicationType, string? expected, params string[] responseType)
    {
        var validator = Validator(CodeTokenIdToken);
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            ApplicationType = applicationType,
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code], responseType],
        });

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expected, result?.Error);
    }
}
