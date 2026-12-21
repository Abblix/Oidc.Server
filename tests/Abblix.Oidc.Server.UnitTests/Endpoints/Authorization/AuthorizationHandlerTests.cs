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
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using System.Linq;
using Core = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public class AuthorizationHandlerTests
{
    private readonly Mock<IAuthorizationRequestFetcher> _fetcher;
    private readonly Mock<IAuthorizationRequestValidator> _validator;
    private readonly Mock<IAuthorizationRequestProcessor> _processor;
    private readonly Mock<IAuthorizationResponseEncoder> _encoder;
    private readonly Mock<IClientInfoProvider> _clients;
    private readonly Mock<IRedirectUriTrustPolicy> _redirectUriTrust;
    private readonly AuthorizationHandler _handler;

    public AuthorizationHandlerTests()
    {
        _fetcher = new Mock<IAuthorizationRequestFetcher>(MockBehavior.Strict);
        _validator = new Mock<IAuthorizationRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<IAuthorizationRequestProcessor>(MockBehavior.Strict);
        _encoder = new Mock<IAuthorizationResponseEncoder>(MockBehavior.Strict);
        _encoder.Setup(e => e.EncodeAsync(
                TestTenant.Matched, It.IsAny<Core.AuthorizationResponse>(), It.IsAny<IClientInfoProvider>()))
            .Returns<TenantDefinition, Core.AuthorizationResponse, IClientInfoProvider>(
                (_, response, _) => Task.FromResult(response));
        _clients = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _clients
            .Setup(c => c.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));
        _redirectUriTrust = new Mock<IRedirectUriTrustPolicy>(MockBehavior.Strict);
        _redirectUriTrust
            .Setup(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()))
            .ReturnsAsync(true);
        _sessions = new Mock<IAuthSessionService>(MockBehavior.Strict);
        SignedIn(new AuthSession("subject", "session", AuthenticatedAt, "local"));
        _cutoffs = new Mock<IRevocationCutoffChecker>(MockBehavior.Strict);
        _cutoffs
            .Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>()))
            .ReturnsAsync(false);
        _handler = new AuthorizationHandler(
            _clients.Object,
            _fetcher.Object,
            _validator.Object,
            _processor.Object,
            _encoder.Object,
            _redirectUriTrust.Object,
            _sessions.Object,
            _cutoffs.Object);
    }

    private readonly Mock<IAuthSessionService> _sessions;
    private readonly Mock<IRevocationCutoffChecker> _cutoffs;

    private static readonly DateTimeOffset AuthenticatedAt = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private void SignedIn(params AuthSession[] sessions)
        => _sessions.Setup(s => s.GetAvailableAuthSessions()).Returns(sessions.ToAsyncEnumerable());

    // RFC 9700 section 4.11.2: the server "MUST always authenticate the user first and, with the exception
    // of the silent authentication use case, prompt the user for credentials when needed, before redirecting the user".
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HandleAsync_AnErrorWithoutAnAuthenticatedUser_SendsToLoginFirst(bool revokedSessionHeld)
    {
        var request = CreateRequest();
        SetUpValidationError(request, request.RedirectUri);
        if (revokedSessionHeld)
        {
            SignedIn(new AuthSession("subject", "revoked", AuthenticatedAt, "local"));
            _cutoffs
                .Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>()))
                .ReturnsAsync(true);
        }
        else
        {
            SignedIn();
        }

        var login = Assert.IsType<LoginRequired>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Same(request, login.Model);
        _encoder.Verify(
            e => e.EncodeAsync(TestTenant.Matched, It.IsAny<Core.AuthorizationResponse>(), It.IsAny<IClientInfoProvider>()),
            Times.Never);
    }

    // A silent request may show no page, and an error with no redirect URI is the server's to answer,
    // so neither owes a login first.
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task HandleAsync_ASilentOrUnredirectedErrorWithoutAUser_IsAnsweredAtOnce(bool silent, bool hasRedirectUri)
    {
        var request = CreateRequest() with { Prompt = silent ? [Prompts.None] : null };
        SetUpValidationError(request, hasRedirectUri ? request.RedirectUri : null);
        SignedIn();

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Equal(hasRedirectUri ? request.RedirectUri : null, error.RedirectUri);
    }

    [Fact]
    public async Task HandleAsync_AnUntrustedClientsErrorWithoutAUser_IsAnsweredAtOnce()
    {
        var request = CreateRequest();
        SetUpValidationError(request, request.RedirectUri);
        SignedIn();
        _redirectUriTrust
            .Setup(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()))
            .ReturnsAsync(false);

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Null(error.RedirectUri);
        _sessions.Verify(s => s.GetAvailableAuthSessions(), Times.Never);
    }

    // Trust is decided once per request: a policy whose answer changed meanwhile must not let an error
    // skip the login and still be redirected.
    [Fact]
    public async Task HandleAsync_AVerdictChangingDuringTheRequest_RedirectsNothingWithoutALogin()
    {
        var request = CreateRequest();
        SetUpValidationError(request, request.RedirectUri);
        SignedIn();
        _redirectUriTrust
            .SetupSequence(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()))
            .ReturnsAsync(false)
            .ReturnsAsync(true);

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Null(error.RedirectUri);
        _redirectUriTrust.Verify(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()), Times.Once);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HandleAsync_AnErrorWithASession_AsksThePolicyOnce(bool trusted)
    {
        var request = CreateRequest();
        SetUpValidationError(request, request.RedirectUri);
        _redirectUriTrust
            .Setup(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()))
            .ReturnsAsync(trusted);

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Equal(trusted ? request.RedirectUri : null, error.RedirectUri);
        _redirectUriTrust.Verify(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_AnErrorNamingNoClientWithoutAUser_IsAnsweredAtOnce()
    {
        var request = CreateRequest() with { ClientId = null };
        SetUpValidationError(request, request.RedirectUri);
        SignedIn();

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Null(error.RedirectUri);
        _sessions.Verify(s => s.GetAvailableAuthSessions(), Times.Never);
    }

    // With no client there are no redirect URIs to trust, so the server answers the error itself.
    [Fact]
    public async Task HandleAsync_AnErrorNamingNoClient_StaysAtTheServer()
    {
        var request = CreateRequest() with { ClientId = null };
        SetUpValidationError(request, request.RedirectUri);

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Null(error.RedirectUri);
    }

    private void SetUpValidationError(AuthorizationRequest request, Uri? redirectUri)
    {
        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)request);
        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>)
                new AuthorizationRequestValidationError(
                    ErrorCodes.InvalidScope, "The scope is not allowed", redirectUri, ResponseModes.Query));
    }

    // RFC 9700 section 4.11.2: the server "SHOULD only automatically redirect the user agent if it
    // trusts the redirection URI". A client the server cannot find is untrusted too.
    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    public async Task HandleAsync_AnError_ReachesTheClientOnlyWhenItsRedirectUrisAreTrusted(
        bool found, bool trusted, bool redirected)
    {
        var request = CreateRequest();
        var fetchError = new AuthorizationRequestValidationError(
            ErrorCodes.InvalidScope, "The scope is not allowed", request.RedirectUri, ResponseModes.QueryJwt);
        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)fetchError);
        _encoder.Setup(e => e.EncodeAsync(
                TestTenant.Matched, It.IsAny<Core.AuthorizationResponse>(), It.IsAny<IClientInfoProvider>()))
            .Returns<TenantDefinition, Core.AuthorizationResponse, IClientInfoProvider>((_, response, _) =>
            {
                ((ClientDeliveredResponse)response).ResponseJwt = "packed";
                return Task.FromResult(response);
            });
        if (!found)
        {
            _clients
                .Setup(c => c.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
                .ReturnsAsync(ClientAbsence.Unknown);
        }
        _redirectUriTrust
            .Setup(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()))
            .ReturnsAsync(trusted);

        var error = Assert.IsType<AuthorizationError>(await _handler.HandleAsync(SingleIssuer.Tenant, request));

        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Equal(redirected ? request.RedirectUri : null, error.RedirectUri);
        Assert.Equal(redirected ? "packed" : null, error.ResponseJwt);
    }

    // A success follows the end user's consent to the client, so it reaches an untrusted client too.
    [Fact]
    public async Task HandleAsync_ASuccess_ReachesAnUntrustedClient()
    {
        var request = CreateRequest();
        var validRequest = new ValidAuthorizationRequest(new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        });
        var success = new SuccessfullyAuthenticated(request, ResponseModes.Query, "session", [])
        {
            SessionPersistence = Abblix.Oidc.Server.Features.UserAuthentication.SessionPersistence.BrowserSession,
        };
        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)request);
        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>)validRequest);
        _processor.Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest)).ReturnsAsync(success);
        _redirectUriTrust
            .Setup(t => t.IsTrustedAsync(TestTenant.Matched, It.IsAny<ClientInfo>()))
            .ReturnsAsync(false);

        Assert.Same(success, await _handler.HandleAsync(SingleIssuer.Tenant, request));
        _redirectUriTrust.VerifyNoOtherCalls();
    }

    private static AuthorizationRequest CreateRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
        ResponseType = [ResponseTypes.Code],
        RedirectUri = new Uri("https://client.example.com/callback"),
        Scope = [Scopes.OpenId],
    };

    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldCallAllComponents()
    {
        var request = CreateRequest();
        var fetchedRequest = CreateRequest();
        var validationContext = new AuthorizationValidationContext(fetchedRequest)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        var validRequest = new ValidAuthorizationRequest(validationContext);
        var processedResponse = new AuthorizationError(request, ErrorCodes.ConsentRequired, "",
            ResponseModes.Query, request.RedirectUri);

        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)(fetchedRequest));

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, fetchedRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(processedResponse);

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(result);
        _fetcher.Verify(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()), Times.Once);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, fetchedRequest, It.IsAny<IClientInfoProvider>()), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_FetchError_ShouldReturnAuthorizationError()
    {
        var request = CreateRequest();
        var fetchError = new AuthorizationRequestValidationError(
            ErrorCodes.InvalidRequest,
            "Failed to fetch request object",
            request.RedirectUri,
            ResponseModes.Query);

        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)(fetchError));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Equal("Failed to fetch request object", error.ErrorDescription);
        _fetcher.Verify(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()), Times.Once);
        _validator.VerifyNoOtherCalls();
        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnAuthorizationError()
    {
        var request = CreateRequest();
        var fetchedRequest = CreateRequest();
        var validationError = new AuthorizationRequestValidationError(
            ErrorCodes.InvalidScope,
            "Invalid scope requested",
            request.RedirectUri,
            ResponseModes.Query);

        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)(fetchedRequest));

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, fetchedRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>)(validationError));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Equal("Invalid scope requested", error.ErrorDescription);
        _fetcher.Verify(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()), Times.Once);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, fetchedRequest, It.IsAny<IClientInfoProvider>()), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    // PAR and request objects replace the parameters, so the fetched request is the one validated.
    [Fact]
    public async Task HandleAsync_ShouldPassFetchedRequestToValidator()
    {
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
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        var validRequest = new ValidAuthorizationRequest(validationContext);
        var processedResponse = new AuthorizationError(fetchedRequest, ErrorCodes.ConsentRequired, "",
            ResponseModes.Query, fetchedRequest.RedirectUri);

        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, originalRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)(fetchedRequest));

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.Is<AuthorizationRequest>(r => r.State == "modified_state"), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(processedResponse);

        await _handler.HandleAsync(SingleIssuer.Tenant, originalRequest);

        _validator.Verify(v => v.ValidateAsync(
            TestTenant.Matched,
            It.Is<AuthorizationRequest>(r => r.State == "modified_state"),
            It.IsAny<IClientInfoProvider>()), Times.Once);
    }

    // RFC 6749 section 4.1.2.1: the error parameter is REQUIRED in an error response.
    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        var request = CreateRequest();
        var fetchError = new AuthorizationRequestValidationError(
            ErrorCodes.UnauthorizedClient,
            "Client not authorized",
            request.RedirectUri,
            ResponseModes.Query);

        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((Result<AuthorizationRequest, AuthorizationRequestValidationError>)(fetchError));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.NotNull(error.Error);
        Assert.NotEmpty(error.Error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallComponentsInOrder()
    {
        var request = CreateRequest();
        var fetchedRequest = CreateRequest();
        var validationContext = new AuthorizationValidationContext(fetchedRequest)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        var validRequest = new ValidAuthorizationRequest(validationContext);
        var processedResponse = new AuthorizationError(request, ErrorCodes.ConsentRequired, "",
            ResponseModes.Query, request.RedirectUri);

        var callOrder = new System.Collections.Generic.List<string>();

        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, request, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(() =>
            {
                callOrder.Add("fetch");
                return (Result<AuthorizationRequest, AuthorizationRequestValidationError>)(fetchedRequest);
            });

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, fetchedRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return (Result<ValidAuthorizationRequest, AuthorizationRequestValidationError>)(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return processedResponse;
            });

        await _handler.HandleAsync(SingleIssuer.Tenant, request);

        Assert.Equal(3, callOrder.Count);
        Assert.Equal("fetch", callOrder[0]);
        Assert.Equal("validate", callOrder[1]);
        Assert.Equal("process", callOrder[2]);
    }
}
