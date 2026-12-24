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
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.PushedAuthorization;

/// <summary>
/// The order a pushed request is handled in: the client is authenticated, and its request object is read after that.
/// </summary>
public class PushedAuthorizationHandlerTests
{
    private const string RequestObject = "eyJ.request.object";

    private readonly ClientInfo _client = new(TestConstants.DefaultClientId);
    private readonly Mock<IAuthorizationRequestFetcher> _fetcher = new(MockBehavior.Strict);
    private readonly Mock<IPushedAuthorizationRequestValidator> _validator = new(MockBehavior.Strict);

    /// <summary>
    /// RFC 9126 section 2.1: the client is authenticated "in the same way as at the token endpoint", here before the
    /// request object is read, and the client_id it sends is its own.
    /// </summary>
    [Theory]
    [InlineData(false, TestConstants.DefaultClientId, ErrorCodes.InvalidClient)]
    [InlineData(true, "another-client", ErrorCodes.InvalidRequest)]
    public async Task TheClient_IsAuthenticatedBeforeTheRequestObjectIsRead(
        bool authenticates, string named, string expectedError)
    {
        var handler = CreateHandler(Authenticating(authenticates ? _client : null));

        var response = await handler.HandleAsync(
            new AuthorizationRequest { ClientId = named, Request = RequestObject }, new ClientRequest());

        Assert.Equal(expectedError, Assert.IsType<AuthorizationError>(response).Error);
        _fetcher.VerifyNoOtherCalls();
    }

    /// <summary>
    /// RFC 9126 section 3: the object sent without a client_id beside it is read for the client that authenticated;
    /// plain parameters still name it themselves (section 2.1).
    /// </summary>
    [Theory]
    [InlineData(RequestObject, null, TestConstants.DefaultClientId)]
    [InlineData(RequestObject, TestConstants.DefaultClientId, TestConstants.DefaultClientId)]
    [InlineData(null, null, null)]
    public async Task ARequestObjectAlone_IsReadForTheClientThatAuthenticated(
        string? requestObject, string? named, string? readFor)
    {
        var (fetched, _) = await HandleAsync(
            Authenticating(_client), new AuthorizationRequest { ClientId = named, Request = requestObject });

        Assert.Equal(readFor, fetched.ClientId);
        Assert.True(fetched.IsBeingPushed);
    }

    /// <summary>
    /// The credentials are presented once: the validation is handed the client they authenticated.
    /// </summary>
    [Fact]
    public async Task TheValidation_IsHandedTheClientThatAuthenticated()
    {
        var (_, validated) = await HandleAsync(
            Authenticating(_client), new AuthorizationRequest { ClientId = _client.ClientId, Request = RequestObject });

        Assert.Same(_client, validated.AuthenticatedClient);
    }

    /// <summary>
    /// Built without an authenticator, the handler leaves the client to the validation.
    /// </summary>
    [Fact]
    public async Task WithoutAnAuthenticator_TheRequestIsReadAsReceived()
    {
        var (fetched, validated) = await HandleAsync(
            authenticator: null, new AuthorizationRequest { ClientId = "another-client", Request = RequestObject });

        Assert.Equal("another-client", fetched.ClientId);
        Assert.True(fetched.IsBeingPushed);
        Assert.Null(validated.AuthenticatedClient);
    }

    /// <summary>
    /// RFC 9126 section 2.1: request_uri "MUST NOT be provided" in a pushed request. Strict request object processing
    /// (RFC 9101 section 6.3, which FAPI 2.0 mandates) rebuilds the request from the request object alone, so the
    /// request_uri a client sent beside it must still reach the validator that refuses it.
    /// </summary>
    [Fact]
    public async Task ARequestUriDroppedByStrictProcessing_StillReachesTheValidator()
    {
        var sent = new Uri("https://client.example.com/request.jwt");
        _fetcher
            .Setup(f => f.FetchAsync(It.IsAny<AuthorizationRequest>()))
            .ReturnsAsync(new AuthorizationRequest { ResponseType = [ResponseTypes.Code] });
        AuthorizationRequest? validated = null;
        _validator
            .Setup(v => v.ValidateAsync(It.IsAny<AuthorizationRequest>(), It.IsAny<ClientRequest>()))
            .Callback((AuthorizationRequest request, ClientRequest _) => validated = request)
            .ReturnsAsync(ErrorFactory.InvalidRequest("refused"));

        await CreateHandler(Authenticating(_client)).HandleAsync(
            new AuthorizationRequest { ClientId = _client.ClientId, Request = RequestObject, RequestUri = sent },
            new ClientRequest());

        Assert.NotNull(validated);
        Assert.Equal(sent, validated.RequestUri);
        Assert.Equal(ResponseTypes.Code, Assert.Single(validated.ResponseType ?? []));
    }

    private async Task<(AuthorizationRequest Fetched, ClientRequest Validated)> HandleAsync(
        IClientAuthenticator? authenticator, AuthorizationRequest request)
    {
        AuthorizationRequest? fetched = null;
        _fetcher
            .Setup(f => f.FetchAsync(It.IsAny<AuthorizationRequest>()))
            .Callback((AuthorizationRequest received) => fetched = received)
            .ReturnsAsync((AuthorizationRequest received) => received);

        ClientRequest? validated = null;
        _validator
            .Setup(v => v.ValidateAsync(It.IsAny<AuthorizationRequest>(), It.IsAny<ClientRequest>()))
            .Callback((AuthorizationRequest _, ClientRequest received) => validated = received)
            .ReturnsAsync(ErrorFactory.InvalidRequest("refused"));

        await CreateHandler(authenticator).HandleAsync(request, new ClientRequest());

        Assert.NotNull(fetched);
        Assert.NotNull(validated);
        return (fetched, validated);
    }

    private PushedAuthorizationHandler CreateHandler(IClientAuthenticator? authenticator) => new(
        _fetcher.Object,
        _validator.Object,
        new Mock<IPushedAuthorizationRequestProcessor>(MockBehavior.Strict).Object,
        authenticator);

    private static IClientAuthenticator Authenticating(ClientInfo? client)
    {
        var authenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        authenticator.Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>())).ReturnsAsync(client);
        return authenticator.Object;
    }
}
