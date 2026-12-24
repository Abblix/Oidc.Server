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
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.RequestFetching;

/// <summary>
/// Unit tests for <see cref="RequestObjectFetchAdapter"/> verifying the OIDC Core §6.1 rule:
/// response_type and client_id passed in the OAuth request syntax must match the values inside
/// the request object when the object carries them.
/// </summary>
public class RequestObjectFetchAdapterTests
{
    private const string ClientId = "client-1";
    private const string RequestJwt = "header.payload.signature";

    private readonly Mock<IRequestObjectFetcher> _requestObjectFetcher = new(MockBehavior.Strict);
    private readonly RequestObjectFetchAdapter _adapter;

    public RequestObjectFetchAdapterTests()
    {
        _adapter = new RequestObjectFetchAdapter(_requestObjectFetcher.Object);
    }

    private static AuthorizationRequest CreateRequest(
        string? clientId = ClientId,
        string[]? responseType = null,
        string? prompt = null) => new()
    {
        Prompt = prompt,
        ClientId = clientId,
        ResponseType = responseType ?? [ResponseTypes.Code],
        RedirectUri = new Uri("https://client.example.com/cb"),
        Request = RequestJwt,
    };

    private void SetupFetcher(AuthorizationRequest merged) =>
        _requestObjectFetcher
            .Setup(f => f.FetchAsync(
                It.IsAny<ClientInfo?>(), It.IsAny<AuthorizationRequest>(), RequestJwt,
                It.IsAny<Func<ClientInfo, string?>?>()))
            .ReturnsAsync(merged);

    [Fact]
    public async Task FetchAsync_MatchingParameters_ReturnsMergedRequest()
    {
        var outer = CreateRequest();
        SetupFetcher(CreateRequest());

        var result = await _adapter.FetchAsync(outer);

        Assert.True(result.TryGetSuccess(out _));
    }

    /// <summary>
    /// OIDC Core §6.1: a request object carrying a different client_id than the OAuth request
    /// syntax must be rejected - otherwise the object could silently swap the client identity.
    /// </summary>
    [Fact]
    public async Task FetchAsync_ClientIdMismatch_ReturnsError()
    {
        var outer = CreateRequest(clientId: ClientId);
        SetupFetcher(CreateRequest(clientId: "another-client"));

        var result = await _adapter.FetchAsync(outer);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// OIDC Core §6.1: the same matching rule applies to response_type - a request object must not
    /// silently switch the flow relative to what the plain OAuth parameters declared.
    /// </summary>
    [Fact]
    public async Task FetchAsync_ResponseTypeMismatch_ReturnsError()
    {
        var outer = CreateRequest(responseType: [ResponseTypes.Code]);
        SetupFetcher(CreateRequest(responseType: [ResponseTypes.Code, ResponseTypes.IdToken]));

        var result = await _adapter.FetchAsync(outer);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// The result names the object that was validated, whether the merged request lost it (RFC 9101 section 6.3) or
    /// names another one.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("other.payload.signature")]
    public async Task FetchAsync_TheMergedRequest_KeepsTheValidatedObject(string? merged)
    {
        SetupFetcher(CreateRequest() with { Request = merged });

        var result = await _adapter.FetchAsync(CreateRequest());

        Assert.True(result.TryGetSuccess(out var fetched));
        Assert.Equal(RequestJwt, fetched.Request);
    }

    /// <summary>
    /// A stored request had its object applied when it arrived, so the object is not read again.
    /// </summary>
    [Fact]
    public async Task FetchAsync_StoredRequest_IsReturnedAsStored()
    {
        var stored = CreateRequest() with { PushedRequestUri = new Uri(RequestUrn.Prefix + "stored") };

        var result = await _adapter.FetchAsync(stored);

        Assert.True(result.TryGetSuccess(out var request));
        Assert.Same(stored, request);
        _requestObjectFetcher.VerifyNoOtherCalls();
    }

    /// <summary>
    /// A prompt inside the object is held to the values the query is held to; an empty one asks for nothing.
    /// </summary>
    [Theory]
    [InlineData("login consent", false)]
    [InlineData("Login", false)]
    [InlineData(Prompts.Login, true)]
    [InlineData(Prompts.None, true)]
    [InlineData("", true)]
    [InlineData(null, true)]
    public async Task FetchAsync_PromptInsideTheObject_IsHeldToTheSupportedValues(string? prompt, bool accepted)
    {
        SetupFetcher(CreateRequest(prompt: prompt));

        var result = await _adapter.FetchAsync(CreateRequest());

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    /// <summary>
    /// An object rebinding the request to another client is told about that before its prompt.
    /// </summary>
    [Fact]
    public async Task FetchAsync_ClientIdMismatchAndUnsupportedPrompt_ReportsTheMismatch()
    {
        SetupFetcher(CreateRequest(clientId: "another-client", prompt: "login consent"));

        var result = await _adapter.FetchAsync(CreateRequest());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// RFC 9101 section 5 makes client_id REQUIRED beside the object, hence invalid_request before the object is read.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task FetchAsync_ARequestObjectWithoutAnOuterClientId_IsRefusedUnread(string? clientId)
    {
        var result = await _adapter.FetchAsync(CreateRequest(clientId: clientId));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        _requestObjectFetcher.VerifyNoOtherCalls();
    }

    /// <summary>
    /// The object is read for the client the request names, found first; an unknown one is refused and nothing is read.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FetchAsync_FindsTheNamedClientBeforeTheObjectIsRead(bool registered)
    {
        var client = registered ? new ClientInfo(ClientId) : null;
        var clients = new Mock<IClientInfoProvider>();
        clients.Setup(c => c.TryFindClientAsync(ClientId)).ReturnsAsync(client);
        if (registered)
        {
            _requestObjectFetcher
                .Setup(f => f.FetchAsync(
                    client, It.IsAny<AuthorizationRequest>(), RequestJwt, It.IsAny<Func<ClientInfo, string?>?>()))
                .ReturnsAsync(CreateRequest());
        }

        var result = await new RequestObjectFetchAdapter(_requestObjectFetcher.Object, clients.Object)
            .FetchAsync(CreateRequest());

        Assert.Equal(registered, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }
}
