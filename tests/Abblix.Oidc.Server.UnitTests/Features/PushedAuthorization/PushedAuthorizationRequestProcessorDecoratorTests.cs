// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PushedAuthorization;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.PushedAuthorization;

/// <summary>
/// Unit tests for <see cref="PushedAuthorizationRequestProcessorDecorator"/> verifying single-use
/// enforcement of a pushed authorization <c>request_uri</c> per RFC 9126 §6.
/// </summary>
public class PushedAuthorizationRequestProcessorDecoratorTests
{
    private readonly Mock<IAuthorizationRequestProcessor> _inner;
    private readonly Mock<IAuthorizationRequestStorage> _storage;
    private readonly Mock<IConsumedRequestUriRegistry> _consumedRequestUris = new();
    private readonly FakeTimeProvider _timeProvider = new();
    private readonly OidcOptions _options = new() { LoginSessionExpiresIn = TimeSpan.FromMinutes(7) };
    private readonly PushedAuthorizationRequestProcessorDecorator _decorator;

    public PushedAuthorizationRequestProcessorDecoratorTests()
    {
        _inner = new Mock<IAuthorizationRequestProcessor>(MockBehavior.Strict);
        _storage = new Mock<IAuthorizationRequestStorage>(MockBehavior.Strict);

        // No flow has ended unless a test says so
        _consumedRequestUris
            .Setup(r => r.TryConsumeAsync(It.IsAny<Uri>(), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        _decorator = new PushedAuthorizationRequestProcessorDecorator(
            _inner.Object,
            _storage.Object,
            _consumedRequestUris.Object,
            Options.Create(_options),
            _timeProvider);
    }

    private static ValidAuthorizationRequest CreateValidRequest(
        Uri? requestUri,
        DateTimeOffset? promptedAt = null,
        Uri? pushedBy = null)
    {
        var model = new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            PushedRequestUri = requestUri,
            Prompted = promptedAt is { } shownAt
                ? new Dictionary<string, DateTimeOffset> { [Prompts.Login] = shownAt }
                : null,
            OriginRequestUri = pushedBy,
        };
        var context = new AuthorizationValidationContext(model)
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };
        return new ValidAuthorizationRequest(context);
    }

    private static SuccessfullyAuthenticated Success(ValidAuthorizationRequest request)
        => new(request.Model, ResponseModes.Query, "session_1", Array.Empty<string>());

    /// <summary>
    /// On a terminal success originating from a pushed request, the request_uri is consumed exactly once.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_SuccessWithPushedRequestUri_ConsumesRequestUri()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:single-use");
        var request = CreateValidRequest(requestUri);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(Success(request));
        _storage.Setup(s => s.TryGetAsync(requestUri, true)).ReturnsAsync((AuthorizationRequest?)null);

        var response = await _decorator.ProcessAsync(request);

        Assert.IsType<SuccessfullyAuthenticated>(response);
        _storage.Verify(s => s.TryGetAsync(requestUri, true), Times.Once);
    }

    // Left unconsumed, the pushed request_uri would outlive the code.
    [Fact]
    public async Task ProcessAsync_SuccessThroughLoginPage_ConsumesPushedRequestUriToo()
    {
        var pageUri = new Uri("urn:ietf:params:oauth:request_uri:login-page");
        var pushedUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        var request = CreateValidRequest(pageUri, pushedBy: pushedUri);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(Success(request));
        _storage.Setup(s => s.TryGetAsync(It.IsAny<Uri>(), true)).ReturnsAsync((AuthorizationRequest?)null);

        await _decorator.ProcessAsync(request);

        _storage.Verify(s => s.TryGetAsync(pageUri, true), Times.Once);
        _storage.Verify(s => s.TryGetAsync(pushedUri, true), Times.Once);
        _consumedRequestUris.Verify(
            r => r.TryConsumeAsync(pushedUri, _timeProvider.GetUtcNow() + _options.LoginSessionExpiresIn),
            Times.Once);
    }

    // A page the flow was sent to before is still one of its pages, so the end is recorded here too.
    [Fact]
    public async Task ProcessAsync_SuccessOnRequestUriFlowBeganWith_RecordsFlowEnded()
    {
        var pushedUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        var request = CreateValidRequest(pushedUri, pushedBy: pushedUri);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(Success(request));
        _storage.Setup(s => s.TryGetAsync(pushedUri, true)).ReturnsAsync((AuthorizationRequest?)null);

        await _decorator.ProcessAsync(request);

        _consumedRequestUris.Verify(
            r => r.TryConsumeAsync(pushedUri, _timeProvider.GetUtcNow() + _options.LoginSessionExpiresIn),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_SuccessOnPageOfEndedFlow_ReturnsInvalidRequestUri()
    {
        var pageUri = new Uri("urn:ietf:params:oauth:request_uri:refreshed-page");
        var pushedUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        var request = CreateValidRequest(pageUri, pushedBy: pushedUri);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(Success(request));
        _consumedRequestUris
            .Setup(r => r.TryConsumeAsync(pushedUri, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(false);

        var response = await _decorator.ProcessAsync(request);

        var error = Assert.IsType<AuthorizationError>(response);
        Assert.Equal(ErrorCodes.InvalidRequestUri, error.Error);
        _storage.Verify(s => s.TryGetAsync(It.IsAny<Uri>(), It.IsAny<bool>()), Times.Never);
    }

    // Each page has its code before either ends the flow.
    [Fact]
    public async Task ProcessAsync_TwoPagesOfOneFlowTogether_OneIsAnsweredWithACode()
    {
        var pushedUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        var first = CreateValidRequest(new Uri("urn:ietf:params:oauth:request_uri:page-1"), pushedBy: pushedUri);
        var second = CreateValidRequest(new Uri("urn:ietf:params:oauth:request_uri:page-2"), pushedBy: pushedUri);

        var issued = 0;
        var bothIssued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse> IssueAsync(
            ValidAuthorizationRequest request)
        {
            if (Interlocked.Increment(ref issued) == 2)
                bothIssued.SetResult();

            await bothIssued.Task;
            return Success(request);
        }

        _inner.Setup(p => p.ProcessAsync(first)).Returns(() => IssueAsync(first));
        _inner.Setup(p => p.ProcessAsync(second)).Returns(() => IssueAsync(second));
        _storage.Setup(s => s.TryGetAsync(It.IsAny<Uri>(), true)).ReturnsAsync((AuthorizationRequest?)null);

        var decorator = new PushedAuthorizationRequestProcessorDecorator(
            _inner.Object,
            _storage.Object,
            new ConsumedRequestUriRegistry(
                new DistributedCacheStorage(
                    new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                    new ProtobufSerializer()),
                new EntityStorageKeyFactory(),
                TimeProvider.System),
            Options.Create(_options),
            // The clock the in-memory cache expires entries by, so the record outlives the test
            TimeProvider.System);

        var responses = await Task.WhenAll(decorator.ProcessAsync(first), decorator.ProcessAsync(second));

        Assert.Single(responses, response => response is SuccessfullyAuthenticated);
        Assert.Single(responses, response => response is AuthorizationError { Error: ErrorCodes.InvalidRequestUri });
    }

    [Fact]
    public async Task ConstructedWithoutARegistry_ConsumesTheRequestUris()
    {
        var pageUri = new Uri("urn:ietf:params:oauth:request_uri:login-page");
        var pushedUri = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        var request = CreateValidRequest(pageUri, pushedBy: pushedUri);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(Success(request));
        _storage.Setup(s => s.TryGetAsync(It.IsAny<Uri>(), true)).ReturnsAsync((AuthorizationRequest?)null);

        var response = await new PushedAuthorizationRequestProcessorDecorator(_inner.Object, _storage.Object)
            .ProcessAsync(request);

        Assert.IsType<SuccessfullyAuthenticated>(response);
        _storage.Verify(s => s.TryGetAsync(pageUri, true), Times.Once);
        _storage.Verify(s => s.TryGetAsync(pushedUri, true), Times.Once);
    }

    /// <summary>
    /// A success on a non-pushed request (no request_uri) leaves storage untouched.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_SuccessWithoutPushedRequestUri_DoesNotConsume()
    {
        var request = CreateValidRequest(requestUri: null);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(Success(request));

        await _decorator.ProcessAsync(request);

        _storage.Verify(s => s.TryGetAsync(It.IsAny<Uri>(), It.IsAny<bool>()), Times.Never);
    }

    // Left behind, the old page's request_uri would let the browser skip signing in again until it expires.
    [Fact]
    public async Task ProcessAsync_ReturnFromPromptedPageSentOnward_ConsumesRequestUri()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:login-page");
        var request = CreateValidRequest(requestUri, promptedAt: DateTimeOffset.UnixEpoch);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(new LoginRequired(request.Model));
        _storage.Setup(s => s.TryGetAsync(requestUri, true)).ReturnsAsync((AuthorizationRequest?)null);

        await _decorator.ProcessAsync(request);

        _storage.Verify(s => s.TryGetAsync(requestUri, true), Times.Once);
    }

    /// <summary>
    /// An interactive continuation (login / consent / account selection) leaves the request_uri in place so
    /// the user agent can re-enter the authorization endpoint with the same URN.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_InteractiveContinuation_DoesNotConsume()
    {
        var requestUri = new Uri("urn:ietf:params:oauth:request_uri:still-valid");
        var request = CreateValidRequest(requestUri);
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(new LoginRequired(request.Model));

        await _decorator.ProcessAsync(request);

        _storage.Verify(s => s.TryGetAsync(It.IsAny<Uri>(), It.IsAny<bool>()), Times.Never);
    }
}
