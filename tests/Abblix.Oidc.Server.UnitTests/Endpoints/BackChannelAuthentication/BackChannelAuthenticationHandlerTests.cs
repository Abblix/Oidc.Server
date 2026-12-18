// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

// CIBA Core 1.0 section 7.2: the client is authenticated before its signed request is validated.
public class BackChannelAuthenticationHandlerTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    private readonly Mock<IClientAuthenticator> _clientAuthenticator = new(MockBehavior.Strict);
    private readonly Mock<IBackChannelAuthenticationRequestFetcher> _fetcher = new(MockBehavior.Strict);
    private readonly Mock<IBackChannelAuthenticationRequestValidator> _validator = new(MockBehavior.Strict);
    private readonly Mock<IBackChannelAuthenticationRequestProcessor> _processor = new(MockBehavior.Strict);

    private readonly BackChannelAuthenticationRequest _request = new() { Request = "header.payload.signature" };
    private readonly ClientRequest _clientRequest = new() { ClientId = "client-1" };

    private static ClientInfo CibaClient() => new("client-1")
    {
        AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Ciba],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
    };

    private BackChannelAuthenticationHandler Handler() => new(
        _clientAuthenticator.Object,
        Clients, _fetcher.Object, _validator.Object, _processor.Object);

    // CIBA Core 1.0 section 13 answers invalid_client. The strict fetcher, validator and processor
    // fail the test if called.
    [Fact]
    public async Task AnUnauthenticatedCaller_IsInvalidClient_BeforeTheRequestIsRead()
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var result = await Handler().HandleAsync(SingleIssuer.Tenant, _request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
    }

    // CIBA Core 1.0 section 13 answers unauthorized_client, and section 7.1, "The Client MUST authenticate",
    // rules out the method "none".
    [Theory]
    [InlineData(new[] { GrantTypes.AuthorizationCode, GrantTypes.RefreshToken }, ClientAuthenticationMethods.ClientSecretBasic, BackchannelTokenDeliveryModes.Poll)]
    [InlineData(new string[0], ClientAuthenticationMethods.ClientSecretBasic, BackchannelTokenDeliveryModes.Poll)]
    [InlineData(new[] { "urn:openid:params:grant-type:CIBA" }, ClientAuthenticationMethods.ClientSecretBasic, BackchannelTokenDeliveryModes.Poll)]
    [InlineData(new[] { GrantTypes.Ciba }, ClientAuthenticationMethods.None, BackchannelTokenDeliveryModes.Poll)]
    [InlineData(new[] { GrantTypes.Ciba }, ClientAuthenticationMethods.ClientSecretBasic, null)]
    public async Task AClientTheFlowIsNotOpenTo_IsUnauthorized_BeforeTheRequestIsRead(
        string[] grantTypes, string authenticationMethod, string? deliveryMode)
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(new ClientInfo("client-1")
            {
                AllowedGrantTypes = grantTypes,
                TokenEndpointAuthMethod = authenticationMethod,
                BackChannelTokenDeliveryMode = deliveryMode,
            });

        var result = await Handler().HandleAsync(SingleIssuer.Tenant, _request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    // A pairwise client is given an end user's identifier only through the URI of its delivery mode within its sector,
    // and by a key it publishes there in poll and ping, so the flow is closed to one with neither, before any user is
    // asked. The strict fetcher, validator and processor fail the test if called.
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://elsewhere.example.net/keys", ClientAuthenticationMethods.PrivateKeyJwt, null)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://client.example.com/keys", ClientAuthenticationMethods.ClientSecretBasic, null)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, "https://client.example.com/keys", ClientAuthenticationMethods.ClientSecretBasic, null)]
    [InlineData(BackchannelTokenDeliveryModes.Push, null, ClientAuthenticationMethods.ClientSecretBasic, "https://elsewhere.example.net/notify")]
    public async Task APairwiseClientWithNoProofOfItsSector_IsUnauthorized_BeforeTheRequestIsRead(
        string deliveryMode, string? jwksUri, string authenticationMethod, string? notificationEndpoint)
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(CibaClient() with
            {
                SubjectType = SubjectTypes.Pairwise,
                SectorIdentifier = "client.example.com",
                TokenEndpointAuthMethod = authenticationMethod,
                BackChannelTokenDeliveryMode = deliveryMode,
                JwksUri = jwksUri is null ? null : new Uri(jwksUri),
                BackChannelClientNotificationEndpoint = notificationEndpoint is null ? null : new Uri(notificationEndpoint),
            });

        var result = await Handler().HandleAsync(SingleIssuer.Tenant, _request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://client.example.com/keys", ClientAuthenticationMethods.PrivateKeyJwt, null)]
    [InlineData(BackchannelTokenDeliveryModes.Push, null, ClientAuthenticationMethods.ClientSecretBasic, "https://client.example.com/notify")]
    public async Task APairwiseClientWithItsSectorProven_IsHandedToTheFetcher(
        string deliveryMode, string? jwksUri, string authenticationMethod, string? notificationEndpoint)
    {
        var client = CibaClient() with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "client.example.com",
            TokenEndpointAuthMethod = authenticationMethod,
            BackChannelTokenDeliveryMode = deliveryMode,
            JwksUri = jwksUri is null ? null : new Uri(jwksUri),
            BackChannelClientNotificationEndpoint = notificationEndpoint is null ? null : new Uri(notificationEndpoint),
        };
        var refusal = new OidcError(ErrorCodes.InvalidScope, "refused");
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(client);
        _fetcher.Setup(f => f.FetchAsync(TestTenant.Matched, client, _request)).ReturnsAsync(_request);
        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, client, _request, _clientRequest))
            .ReturnsAsync(refusal);

        var result = await Handler().HandleAsync(SingleIssuer.Tenant, _request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Same(refusal, error);
    }

    [Fact]
    public async Task TheAuthenticatedClient_IsHandedToTheFetcherAndTheValidator_AuthenticatingOnce()
    {
        var client = CibaClient();
        var fetched = _request with { LoginHint = "end-user" };
        var refusal = new OidcError(ErrorCodes.InvalidScope, "refused");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(client);
        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, client, _request))
            .ReturnsAsync(fetched);
        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, client, fetched, _clientRequest))
            .ReturnsAsync(refusal);

        var result = await Handler().HandleAsync(SingleIssuer.Tenant, _request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Same(refusal, error);
        _clientAuthenticator.Verify(
            a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()), Times.Once);
    }

    [Fact]
    public async Task ARefusedRequestObject_IsAnsweredWithTheFetchersError()
    {
        var client = CibaClient();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, _clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(client);
        _fetcher
            .Setup(f => f.FetchAsync(TestTenant.Matched, client, _request))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidRequestObject, "The request object is invalid."));

        var result = await Handler().HandleAsync(SingleIssuer.Tenant, _request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }
}
