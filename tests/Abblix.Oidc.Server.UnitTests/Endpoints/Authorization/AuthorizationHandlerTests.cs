// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Core = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

/// <summary>
/// Unit tests for <see cref="AuthorizationHandler"/> verifying request orchestration
/// (fetch → validate → process) per OAuth 2.0/OIDC specifications.
/// </summary>
public class AuthorizationHandlerTests
{
    private readonly Mock<IAuthorizationRequestFetcher> _fetcher;
    private readonly Mock<IAuthorizationRequestValidator> _validator;
    private readonly Mock<IAuthorizationRequestProcessor> _processor;
    private readonly Mock<IAuthorizationResponseEncoder> _encoder;
    private readonly AuthorizationHandler _handler;

    public AuthorizationHandlerTests()
    {
        _fetcher = new Mock<IAuthorizationRequestFetcher>(MockBehavior.Strict);
        _validator = new Mock<IAuthorizationRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<IAuthorizationRequestProcessor>(MockBehavior.Strict);
        _encoder = new Mock<IAuthorizationResponseEncoder>(MockBehavior.Strict);
        _encoder.Setup(e => e.EncodeAsync(It.IsAny<Core.AuthorizationResponse>())).Returns(Task.CompletedTask);
        _handler = new AuthorizationHandler(
            _fetcher.Object,
            _validator.Object,
            _processor.Object,
            _encoder.Object);
    }

    private static readonly AuthSession Session = new(
        "subject", "session", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), "local");

    /// <summary>
    /// The answer to a request the validator refuses with invalid_scope, on a server holding these sessions.
    /// </summary>
    private async Task<Core.AuthorizationResponse> RefuseAsync(
        AuthorizationRequest received, AuthorizationRequest fetched, Uri? redirectUri, bool revoked, params AuthSession[] sessions)
    {
        _fetcher.Setup(f => f.FetchAsync(received)).ReturnsAsync(fetched);
        _validator.Setup(v => v.ValidateAsync(fetched)).ReturnsAsync(new AuthorizationRequestValidationError(
            ErrorCodes.InvalidScope, "The scope is not available", redirectUri, ResponseModes.Query));

        var sessionService = new Mock<IAuthSessionService>(MockBehavior.Strict);
        sessionService.Setup(s => s.GetAvailableAuthSessions()).Returns(sessions.ToAsyncEnumerable());
        var cutoffs = new Mock<IRevocationCutoffChecker>(MockBehavior.Strict);
        cutoffs.Setup(c => c.IsSessionRefusedAsync(It.IsAny<AuthSession>())).ReturnsAsync(revoked);

        var handler = new AuthorizationHandler(
            _fetcher.Object,
            _validator.Object,
            _processor.Object,
            _encoder.Object,
            sessionService.Object,
            cutoffs.Object);
        return await handler.HandleAsync(received);
    }

    /// <summary>
    /// RFC 9700 section 4.11.2: the end user is authenticated before an error is redirected. The login page is handed
    /// the request as it was fetched; a session a revocation refuses is nobody signed in.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HandleAsync_RedirectedErrorWithNobodySignedIn_AsksForLoginFirst(bool revokedSessionHeld)
    {
        var fetched = CreateRequest();

        var response = await RefuseAsync(
            CreateRequest(), fetched, fetched.RedirectUri, revoked: true, revokedSessionHeld ? [Session] : []);

        Assert.Same(fetched, Assert.IsType<LoginRequired>(response).Model);
        _encoder.Verify(e => e.EncodeAsync(It.IsAny<Core.AuthorizationResponse>()), Times.Never);
    }

    /// <summary>
    /// Answered at once: a silent request, which may show no page, an error no redirect URI receives, and one whose
    /// end user is signed in.
    /// </summary>
    [Theory]
    [InlineData(true, true, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, true)]
    public async Task HandleAsync_ErrorOwingNoLogin_IsAnsweredAtOnce(bool silent, bool redirected, bool signedIn)
    {
        var request = CreateRequest() with { Prompt = silent ? Prompts.None : null };
        var redirectUri = redirected ? request.RedirectUri : null;

        var response = await RefuseAsync(request, request, redirectUri, revoked: false, signedIn ? [Session] : []);

        var error = Assert.IsType<AuthorizationError>(response);
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Equal(redirectUri, error.RedirectUri);
        _encoder.Verify(e => e.EncodeAsync(error), Times.Once);
    }

    private static AuthorizationRequest CreateRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
        ResponseType = [ResponseTypes.Code],
        RedirectUri = new Uri("https://client.example.com/callback"),
        Scope = [Scopes.OpenId],
    };

    /// <summary>
    /// Verifies successful authorization flow: fetch → validate → process.
    /// Tests happy path where all steps succeed.
    /// </summary>
    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldCallAllComponents()
    {
        // Arrange
        var request = CreateRequest();
        var fetchedRequest = CreateRequest();
        var validationContext = new AuthorizationValidationContext(fetchedRequest)
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        var validRequest = new ValidAuthorizationRequest(validationContext);
        var processedResponse = new AuthorizationError(request, ErrorCodes.ConsentRequired, "",
            ResponseModes.Query, request.RedirectUri);

        _fetcher
            .Setup(f => f.FetchAsync(request))
            .ReturnsAsync(Result<AuthorizationRequest, AuthorizationRequestValidationError>
                .Success(fetchedRequest));

        _validator
            .Setup(v => v.ValidateAsync(fetchedRequest))
            .ReturnsAsync(Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>
                .Success(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(validRequest))
            .ReturnsAsync(processedResponse);

        // Act
        var result = await _handler.HandleAsync(request);

        // Assert
        Assert.NotNull(result);
        _fetcher.Verify(f => f.FetchAsync(request), Times.Once);
        _validator.Verify(v => v.ValidateAsync(fetchedRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(validRequest), Times.Once);
    }

    /// <summary>
    /// Verifies fetch error handling.
    /// Per OAuth 2.0, fetch errors (PAR, request object) should return error response.
    /// </summary>
    [Fact]
    public async Task HandleAsync_FetchError_ShouldReturnAuthorizationError()
    {
        // Arrange
        var request = CreateRequest();
        var fetchError = new AuthorizationRequestValidationError(
            ErrorCodes.InvalidRequest,
            "Failed to fetch request object",
            request.RedirectUri,
            ResponseModes.Query);

        _fetcher
            .Setup(f => f.FetchAsync(request))
            .ReturnsAsync(Result<AuthorizationRequest, AuthorizationRequestValidationError>
                .Failure(fetchError));

        // Act
        var result = await _handler.HandleAsync(request);

        // Assert
        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Equal("Failed to fetch request object", error.ErrorDescription);
        _fetcher.Verify(f => f.FetchAsync(request), Times.Once);
        _validator.VerifyNoOtherCalls();
        _processor.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies validation error handling.
    /// Per OAuth 2.0, validation errors should return error response.
    /// </summary>
    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnAuthorizationError()
    {
        // Arrange
        var request = CreateRequest();
        var fetchedRequest = CreateRequest();
        var validationError = new AuthorizationRequestValidationError(
            ErrorCodes.InvalidScope,
            "Invalid scope requested",
            request.RedirectUri,
            ResponseModes.Query);

        _fetcher
            .Setup(f => f.FetchAsync(request))
            .ReturnsAsync(Result<AuthorizationRequest, AuthorizationRequestValidationError>
                .Success(fetchedRequest));

        _validator
            .Setup(v => v.ValidateAsync(fetchedRequest))
            .ReturnsAsync(Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>
                .Failure(validationError));

        // Act
        var result = await _handler.HandleAsync(request);

        // Assert
        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Equal("Invalid scope requested", error.ErrorDescription);
        _fetcher.Verify(f => f.FetchAsync(request), Times.Once);
        _validator.Verify(v => v.ValidateAsync(fetchedRequest), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies request passing from fetcher to validator.
    /// Fetched request should be validated, not original request.
    /// Critical for PAR and request object support.
    /// </summary>
    [Fact]
    public async Task HandleAsync_ShouldPassFetchedRequestToValidator()
    {
        // Arrange
        var originalRequest = CreateRequest();
        var fetchedRequest = new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            State = "modified_state",
        };
        var validationContext = new AuthorizationValidationContext(fetchedRequest)
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        var validRequest = new ValidAuthorizationRequest(validationContext);
        var processedResponse = new AuthorizationError(fetchedRequest, ErrorCodes.ConsentRequired, "",
            ResponseModes.Query, fetchedRequest.RedirectUri);

        _fetcher
            .Setup(f => f.FetchAsync(originalRequest))
            .ReturnsAsync(Result<AuthorizationRequest, AuthorizationRequestValidationError>
                .Success(fetchedRequest));

        _validator
            .Setup(v => v.ValidateAsync(It.Is<AuthorizationRequest>(r => r.State == "modified_state")))
            .ReturnsAsync(Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>
                .Success(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(validRequest))
            .ReturnsAsync(processedResponse);

        // Act
        await _handler.HandleAsync(originalRequest);

        // Assert
        _validator.Verify(v => v.ValidateAsync(
            It.Is<AuthorizationRequest>(r => r.State == "modified_state")), Times.Once);
    }

    /// <summary>
    /// Verifies error response includes error code.
    /// Per OAuth 2.0, error responses MUST include error parameter.
    /// </summary>
    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        // Arrange
        var request = CreateRequest();
        var fetchError = new AuthorizationRequestValidationError(
            ErrorCodes.UnauthorizedClient,
            "Client not authorized",
            request.RedirectUri,
            ResponseModes.Query);

        _fetcher
            .Setup(f => f.FetchAsync(request))
            .ReturnsAsync(Result<AuthorizationRequest, AuthorizationRequestValidationError>
                .Failure(fetchError));

        // Act
        var result = await _handler.HandleAsync(request);

        // Assert
        var error = Assert.IsType<AuthorizationError>(result);
        Assert.NotNull(error.Error);
        Assert.NotEmpty(error.Error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    /// <summary>
    /// Verifies sequential execution: fetch before validate before process.
    /// Tests that components are called in correct order.
    /// </summary>
    [Fact]
    public async Task HandleAsync_ShouldCallComponentsInOrder()
    {
        // Arrange
        var request = CreateRequest();
        var fetchedRequest = CreateRequest();
        var validationContext = new AuthorizationValidationContext(fetchedRequest)
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        var validRequest = new ValidAuthorizationRequest(validationContext);
        var processedResponse = new AuthorizationError(request, ErrorCodes.ConsentRequired, "",
            ResponseModes.Query, request.RedirectUri);

        var callOrder = new System.Collections.Generic.List<string>();

        _fetcher
            .Setup(f => f.FetchAsync(request))
            .ReturnsAsync(() =>
            {
                callOrder.Add("fetch");
                return Result<AuthorizationRequest, AuthorizationRequestValidationError>
                    .Success(fetchedRequest);
            });

        _validator
            .Setup(v => v.ValidateAsync(fetchedRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>
                    .Success(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return processedResponse;
            });

        // Act
        await _handler.HandleAsync(request);

        // Assert
        Assert.Equal(3, callOrder.Count);
        Assert.Equal("fetch", callOrder[0]);
        Assert.Equal("validate", callOrder[1]);
        Assert.Equal("process", callOrder[2]);
    }
}
