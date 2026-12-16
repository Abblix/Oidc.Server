// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.MultiTenancy;
using System;
using Abblix.Jwt;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.RequestFetching;

public class RequestObjectFetchAdapterTests
{
    private const string ClientId = "client-1";
    private const string RequestJwt = "header.payload.signature";

    private readonly Mock<IRequestObjectFetcher> _requestObjectFetcher = new(MockBehavior.Strict);
    private readonly ClientInfo _namedClient = new(ClientId);
    private readonly RequestObjectFetchAdapter _adapter;
    private readonly Mock<IClientInfoProvider> _clients = new();

    public RequestObjectFetchAdapterTests()
    {
        _clients.Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(_namedClient);
        _adapter = new RequestObjectFetchAdapter(_requestObjectFetcher.Object);
    }

    // OpenID Connect Core 1.0 section 6.1 keeps client_id outside the object too, so it is fetched for
    // that client, whose profile bounds every layer of the object before it is read.
    [Fact]
    public async Task FetchAsync_HandsTheFetcherTheClientTheRequestNames()
    {
        SetupFetcher(CreateRequest());

        await _adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clients.Object);

        _requestObjectFetcher.Verify(
            f => f.FetchAsync(
                TestTenant.Matched, _namedClient, It.IsAny<AuthorizationRequest>(), RequestJwt,
                It.IsAny<Func<ClientInfo, string?>?>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()),
            Times.Once);
    }

    // OpenID Connect Core 1.0 section 6.1 lets an unsecured object omit client_id ("if present"),
    // so it is merged over the request as received.
    [Fact]
    public async Task FetchAsync_MergesTheObjectOverTheRequestAsReceived()
    {
        SetupFetcher(CreateRequest());

        await _adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clients.Object);

        _requestObjectFetcher.Verify(
            f => f.FetchAsync(
                TestTenant.Matched, _namedClient, It.Is<AuthorizationRequest>(r => r.ClientId == ClientId), RequestJwt,
                It.IsAny<Func<ClientInfo, string?>?>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()),
            Times.Once);
    }

    // RFC 9101 section 6.3 requires identical client_id values, which binds signed objects only (section 5).
    // OpenID Connect Core 1.0 section 6.1 asks an unsecured one to match only "if present".
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false, true)]
    [InlineData(SigningAlgorithms.RS256, true, false)]
    [InlineData(SigningAlgorithms.None, false, false)]
    [InlineData(SigningAlgorithms.None, true, false)]
    public async Task FetchAsync_RefusesOnlyASignedObjectNamingNoClient(string algorithm, bool namesClient, bool refused)
    {
        var whyRefused = await RuleHandedToTheFetcherAsync(_adapter);

        Assert.Equal(refused, whyRefused(RequestObject(algorithm, namesClient)) is not null);
    }

    // RFC 9126 section 3 step 3: a pushed request is rejected when the object's client_id does not match
    // the authenticated one, an unsecured object included.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false, true)]
    [InlineData(SigningAlgorithms.RS256, true, false)]
    [InlineData(SigningAlgorithms.None, false, true)]
    [InlineData(SigningAlgorithms.None, true, false)]
    public async Task FetchAsync_APushedObject_IsRefusedNamingNoClient(string algorithm, bool namesClient, bool refused)
    {
        var adapter = new PushedRequestObjectFetchAdapter(_requestObjectFetcher.Object);

        var whyRefused = await RuleHandedToTheFetcherAsync(adapter);

        Assert.Equal(refused, whyRefused(RequestObject(algorithm, namesClient)) is not null);
    }

    private async Task<Func<JsonWebToken, string?>> RuleHandedToTheFetcherAsync(RequestObjectFetchAdapter adapter)
    {
        Func<JsonWebToken, string?>? captured = null;
        _requestObjectFetcher
            .Setup(f => f.FetchAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<AuthorizationRequest>(), RequestJwt,
                It.IsAny<Func<ClientInfo, string?>?>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()))
            .Callback((TenantDefinition _, ClientInfo? _, AuthorizationRequest _, string? _, Func<ClientInfo, string?>? _,
                string[] _, Func<JsonWebToken, string?> whyRefused) => captured = whyRefused)
            .ReturnsAsync(CreateRequest());

        await adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clients.Object);

        return captured ?? throw new InvalidOperationException("The fetcher was handed no rule");
    }

    private static JsonWebToken RequestObject(string algorithm, bool namesClient)
    {
        var token = new JsonWebToken { Header = { Algorithm = algorithm } };
        if (namesClient)
            token.Payload.Json[AuthorizationRequest.Parameters.ClientId] = ClientId;

        return token;
    }

    private static AuthorizationRequest CreateRequest(
        string? clientId = ClientId,
        string[]? responseType = null) => new()
    {
        ClientId = clientId,
        ResponseType = responseType ?? [ResponseTypes.Code],
        RedirectUri = new Uri("https://client.example.com/cb"),
        Request = RequestJwt,
    };

    private void SetupFetcher(AuthorizationRequest merged) =>
        _requestObjectFetcher
            .Setup(f => f.FetchAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<AuthorizationRequest>(), RequestJwt,
                It.IsAny<Func<ClientInfo, string?>?>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()))
            .ReturnsAsync(merged);

    // RFC 9101 section 5 makes client_id REQUIRED beside the object, and section 6.3 answers a failed
    // client ID check under RFC 6749, hence invalid_request before the object is read.
    [Fact]
    public async Task FetchAsync_ARequestObjectWithoutAnOuterClientId_IsRefusedUnread()
    {
        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(clientId: null), _clients.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        _requestObjectFetcher.Verify(
            f => f.FetchAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<ClientInfo?>(), It.IsAny<AuthorizationRequest>(),
                It.IsAny<string?>(), It.IsAny<Func<ClientInfo, string?>?>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()),
            Times.Never);
    }

    [Fact]
    public async Task FetchAsync_MatchingParameters_ReturnsMergedRequest()
    {
        var outer = CreateRequest();
        SetupFetcher(CreateRequest());

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, outer, _clients.Object);

        Assert.True(result.TryGetSuccess(out _));
    }

    // OpenID Connect Core 1.0 section 6.1: another client_id in the object would silently swap the client.
    [Fact]
    public async Task FetchAsync_ClientIdMismatch_ReturnsError()
    {
        var outer = CreateRequest(clientId: ClientId);
        SetupFetcher(CreateRequest(clientId: "another-client"));

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, outer, _clients.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    // OpenID Connect Core 1.0 section 6.1 covers response_type too: the object must not switch the flow.
    [Fact]
    public async Task FetchAsync_ResponseTypeMismatch_ReturnsError()
    {
        var outer = CreateRequest(responseType: [ResponseTypes.Code]);
        SetupFetcher(CreateRequest(responseType: [ResponseTypes.Code, ResponseTypes.IdToken]));

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, outer, _clients.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_UnsupportedPrompt_ReturnsInvalidRequest()
    {
        SetupFetcher(CreateRequest() with { Prompt = [Prompts.Login, "unknown"] });

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clients.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // RFC 9101 section 6.3 processing returns the request without "request"; the result must still name
    // the object, or a client required to sign its request objects is refused.
    [Fact]
    public async Task FetchAsync_RequestRebuiltFromObjectAlone_KeepsTheRequestObject()
    {
        SetupFetcher(CreateRequest() with { Request = null });

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clients.Object);

        Assert.True(result.TryGetSuccess(out var fetched));
        Assert.Equal(RequestJwt, fetched.Request);
    }

    [Fact]
    public async Task FetchAsync_RequestMemberInsideObject_KeepsTheValidatedObject()
    {
        SetupFetcher(CreateRequest() with { Request = "other.payload.signature" });

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clients.Object);

        Assert.True(result.TryGetSuccess(out var fetched));
        Assert.Equal(RequestJwt, fetched.Request);
    }

    // A stored request had its object applied already and carries what the server set since,
    // such as the DPoP key its code is bound to, so it passes as stored.
    [Fact]
    public async Task FetchAsync_RequestReadBackFromStorage_PassesAsStored()
    {
        var stored = CreateRequest() with
        {
            PushedRequestUri = new Uri("urn:ietf:params:oauth:request_uri:stored"),
            ProofKeyThumbprint = "stored-thumbprint",
        };

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, stored, _clients.Object);

        Assert.True(result.TryGetSuccess(out var fetched));
        Assert.Same(stored, fetched);
        _requestObjectFetcher.VerifyNoOtherCalls();
    }

    // Of the two faults, rebinding the response type is the graver one.
    [Fact]
    public async Task FetchAsync_ResponseTypeMismatchAndUnsupportedPrompt_ReturnsTheMismatch()
    {
        var outer = CreateRequest(responseType: [ResponseTypes.Code]);
        SetupFetcher(CreateRequest(responseType: [ResponseTypes.IdToken]) with { Prompt = ["unknown"] });

        var result = await _adapter.FetchAsync(SingleIssuer.Tenant, outer, _clients.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }
}
