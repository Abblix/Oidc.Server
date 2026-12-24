// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using AuthorizationResponse = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

// RFC 6749 section 4.1.2.1: the refusal is returned on the redirect URI with the state.
public class AuthorizationResponseEncoderTests
{
    private const string State = "af0ifjsldkj";
    private const string Issuer = "https://auth.example.com";

    private static readonly AuthorizationRequest Model = new()
    {
        ClientId = TestConstants.DefaultClientId,
        ResponseType = [ResponseTypes.Code],
        RedirectUri = TestConstants.DefaultRedirectUri,
        State = State,
    };

    [Theory]
    [InlineData(ResponseModes.QueryJwt, ResponseModes.Query)]
    [InlineData(ResponseModes.FragmentJwt, ResponseModes.Fragment)]
    [InlineData(ResponseModes.FormPostJwt, ResponseModes.FormPost)]
    [InlineData(ResponseModes.Jwt, ResponseModes.Query)]
    public async Task AResponseJwtTheClientCannotReceive_IsAnsweredWithUnauthorizedClientInThePlainMode(
        string responseMode, string deliveryMode)
    {
        var success = new SuccessfullyAuthenticated(Model, responseMode, "session", []) { Code = "code" };

        var response = await HandledAsync(success);

        var error = Assert.IsType<AuthorizationError>(response);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        Assert.Equal(deliveryMode, error.ResponseMode);
        Assert.Null(error.ResponseJwt);
        Assert.Equal(TestConstants.DefaultRedirectUri, error.RedirectUri);
        Assert.Equal(State, error.Model.State);
        Assert.Equal(Issuer, error.Issuer);
    }

    [Fact]
    public async Task AnErrorTheClientCannotReceiveAsAJwt_IsDeliveredInThePlainMode()
    {
        var refusal = new AuthorizationError(
            Model, ErrorCodes.AccessDenied, "denied", ResponseModes.QueryJwt, TestConstants.DefaultRedirectUri);

        var response = await HandledAsync(refusal);

        var error = Assert.IsType<AuthorizationError>(response);
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        Assert.Equal(ResponseModes.Query, error.ResponseMode);
        Assert.Null(error.ResponseJwt);
    }

    /// <summary>
    /// What the authorization endpoint answers where the processor produced <paramref name="processed"/> and the
    /// client cannot be sent a response JWT.
    /// </summary>
    private static async Task<AuthorizationResponse> HandledAsync(AuthorizationResponse processed)
    {
        var fetcher = new Mock<IAuthorizationRequestFetcher>(MockBehavior.Strict);
        fetcher.Setup(f => f.FetchAsync(Model)).ReturnsAsync(Model);

        var valid = new ValidAuthorizationRequest(new AuthorizationValidationContext(Model)
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        });
        var validator = new Mock<IAuthorizationRequestValidator>(MockBehavior.Strict);
        validator.Setup(v => v.ValidateAsync(Model)).ReturnsAsync(valid);

        var processor = new Mock<IAuthorizationRequestProcessor>(MockBehavior.Strict);
        processor.Setup(p => p.ProcessAsync(valid)).ReturnsAsync(processed);

        var builder = new Mock<IResponseJwtBuilder>(MockBehavior.Strict);
        builder
            .Setup(b => b.BuildAsync(
                TestConstants.DefaultClientId, It.IsAny<IReadOnlyList<(string name, string? value)>>()))
            .ThrowsAsync(new ClientJwtRefusedException(
                new ClientJwtRefusal(ClientJwtRefusalCause.NoClientEncryptionKey, "no usable key")));

        var metadata = new Mock<IAuthorizationMetadataProvider>(MockBehavior.Strict);
        metadata.SetupGet(m => m.AuthorizationResponseIssParameterSupported).Returns(true);

        return await new AuthorizationHandler(
            fetcher.Object,
            validator.Object,
            processor.Object,
            new AuthorizationResponseEncoder(
                Mock.Of<IIssuerProvider>(provider => provider.GetIssuer() == Issuer),
                metadata.Object,
                builder.Object)).HandleAsync(Model);
    }
}
