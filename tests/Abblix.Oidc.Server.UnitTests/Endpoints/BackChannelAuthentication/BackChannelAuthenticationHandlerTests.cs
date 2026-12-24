// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

/// <summary>
/// CIBA Core 1.0 section 7.2 has the server authenticate the client before it validates the signed authentication
/// request, so the handler authenticates once, before the request object is read, and hands that client to both
/// the fetcher and the validator.
/// </summary>
public class BackChannelAuthenticationHandlerTests
{
    private readonly Mock<IClientAuthenticator> _clientAuthenticator = new(MockBehavior.Strict);
    private readonly Mock<IBackChannelAuthenticationRequestFetcher> _fetcher = new(MockBehavior.Strict);
    private readonly Mock<IBackChannelAuthenticationRequestValidator> _validator = new(MockBehavior.Strict);
    private readonly Mock<IBackChannelAuthenticationRequestProcessor> _processor = new(MockBehavior.Strict);

    private readonly BackChannelAuthenticationRequest _request = new() { Request = "header.payload.signature" };
    private readonly ClientRequest _clientRequest = new() { ClientId = "client-1" };

    /// <summary>
    /// A confidential client registered for the flow with a delivery mode, which the flow is open to.
    /// </summary>
    private static ClientInfo CibaClient() => new("client-1")
    {
        AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Ciba],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
    };

    private BackChannelAuthenticationHandler Handler() => new(
        _fetcher.Object, _validator.Object, _processor.Object, _clientAuthenticator.Object);

    /// <summary>
    /// A caller that does not authenticate is refused and nothing it sent is read: the strict fetcher, validator and
    /// processor fail the test if called.
    /// </summary>
    [Fact]
    public async Task AnUnauthenticatedCaller_IsRefused_BeforeTheRequestIsRead()
    {
        _clientAuthenticator.Setup(a => a.TryAuthenticateClientAsync(_clientRequest)).ReturnsAsync((ClientInfo?)null);

        var result = await Handler().HandleAsync(_request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    /// <summary>
    /// A client the flow is not open to is refused before its request object is read: one without the CIBA grant, with
    /// the grant in the wrong case, registered with the method "none" (section 7.1, "The Client MUST authenticate"), or
    /// with no token delivery mode.
    /// </summary>
    [Theory]
    [InlineData(new[] { GrantTypes.AuthorizationCode, GrantTypes.RefreshToken }, ClientAuthenticationMethods.ClientSecretBasic, BackchannelTokenDeliveryModes.Poll, ErrorCodes.UnauthorizedClient)]
    [InlineData(new string[0], ClientAuthenticationMethods.ClientSecretBasic, BackchannelTokenDeliveryModes.Poll, ErrorCodes.UnauthorizedClient)]
    [InlineData(new[] { "urn:openid:params:grant-type:CIBA" }, ClientAuthenticationMethods.ClientSecretBasic, BackchannelTokenDeliveryModes.Poll, ErrorCodes.UnauthorizedClient)]
    [InlineData(new[] { GrantTypes.Ciba }, ClientAuthenticationMethods.None, BackchannelTokenDeliveryModes.Poll, ErrorCodes.UnauthorizedClient)]
    [InlineData(new[] { GrantTypes.Ciba }, ClientAuthenticationMethods.ClientSecretBasic, null, ErrorCodes.InvalidClient)]
    public async Task AClientTheFlowIsNotOpenTo_IsRefused_BeforeTheRequestIsRead(
        string[] grantTypes, string authenticationMethod, string? deliveryMode, string expected)
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(_clientRequest))
            .ReturnsAsync(new ClientInfo("client-1")
            {
                AllowedGrantTypes = grantTypes,
                TokenEndpointAuthMethod = authenticationMethod,
                BackChannelTokenDeliveryMode = deliveryMode,
            });

        var result = await Handler().HandleAsync(_request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expected, error.Error);
    }

    /// <summary>
    /// The client that authenticated is the one the request object is fetched for and the one the request is validated
    /// for, and it authenticates once.
    /// </summary>
    [Fact]
    public async Task TheAuthenticatedClient_IsHandedToTheFetcherAndTheValidator_AuthenticatingOnce()
    {
        var client = CibaClient();
        var fetched = new BackChannelAuthenticationRequest { LoginHint = "end-user" };
        ClientInfo? fetchedFor = null;
        ClientInfo? validatedFor = null;

        _clientAuthenticator.Setup(a => a.TryAuthenticateClientAsync(_clientRequest)).ReturnsAsync(client);
        _fetcher
            .Setup(f => f.FetchAsync(It.IsAny<BackChannelAuthenticationRequest>()))
            .Callback((BackChannelAuthenticationRequest request) => fetchedFor = request.AuthenticatedClient)
            .ReturnsAsync(fetched);
        _validator
            .Setup(v => v.ValidateAsync(fetched, It.IsAny<ClientRequest>()))
            .Returns(async (BackChannelAuthenticationRequest request, ClientRequest credentials) =>
            {
                var context = new BackChannelAuthenticationValidationContext(request, credentials);
                Assert.Null(await new ClientValidator(_clientAuthenticator.Object).ValidateAsync(context));
                validatedFor = context.ClientInfo;
                return new OidcError(ErrorCodes.InvalidScope, "refused");
            });

        var result = await Handler().HandleAsync(_request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Same(client, fetchedFor);
        Assert.Same(client, validatedFor);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
    }

    /// <summary>
    /// A request object the fetcher refuses for the authenticated client is answered with the fetcher's error and is
    /// not validated.
    /// </summary>
    [Fact]
    public async Task ARefusedRequestObject_IsAnsweredWithTheFetchersError()
    {
        _clientAuthenticator.Setup(a => a.TryAuthenticateClientAsync(_clientRequest)).ReturnsAsync(CibaClient());
        _fetcher
            .Setup(f => f.FetchAsync(It.IsAny<BackChannelAuthenticationRequest>()))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidRequest, "The request object is invalid."));

        var result = await Handler().HandleAsync(_request, _clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }
}
