// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.RequestFetching;

public class RequestObjectFetchAdapterTests
{
    private const string RequestJwt = "header.payload.signature";

    // The client's security profile bounds every layer of the request object before it is read,
    // and that client's keys and signing algorithm judge it.
    [Fact]
    public async Task FetchAsync_HandsTheServingTenantTheAuthenticatedClientAndTheBackChannelSigningAlgorithm()
    {
        var outer = new BackChannelAuthenticationRequest { Scope = [Scopes.OpenId], Request = RequestJwt };
        var merged = outer with { LoginHint = "end-user" };
        var signingClient = new ClientInfo("client-1")
        {
            BackChannelAuthenticationRequestSigningAlg = SigningAlgorithms.PS256,
        };

        var fetcher = new Mock<IRequestObjectFetcher>(MockBehavior.Strict);
        fetcher
            .Setup(f => f.FetchAsync(
                TestTenant.Matched,
                signingClient, outer,
                RequestJwt,
                It.Is<Func<ClientInfo, string?>>(alg => alg(signingClient) == SigningAlgorithms.PS256),
                It.Is<string[]>(members => members.Length == 0),
                It.IsAny<Func<JsonWebToken, string?>>()))
            .ReturnsAsync(merged);

        var result = await new RequestObjectFetchAdapter(fetcher.Object, Mock.Of<IJwtAlgorithmsProvider>()).FetchAsync(SingleIssuer.Tenant, signingClient, outer);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(merged, value);
    }

    // CIBA Core 1.0 section 13: a refused request object is answered invalid_request.
    [Fact]
    public async Task FetchAsync_ARefusedRequestObject_IsAnsweredInvalidRequest()
    {
        var outer = new BackChannelAuthenticationRequest { Scope = [Scopes.OpenId], Request = RequestJwt };
        var client = new ClientInfo("client-1");

        var fetcher = new Mock<IRequestObjectFetcher>(MockBehavior.Strict);
        fetcher
            .Setup(f => f.FetchAsync(
                TestTenant.Matched, client, outer, RequestJwt,
                It.IsAny<Func<ClientInfo, string?>>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidRequestObject, "The request object is invalid."));

        var result = await new RequestObjectFetchAdapter(fetcher.Object, Mock.Of<IJwtAlgorithmsProvider>()).FetchAsync(SingleIssuer.Tenant, client, outer);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // FAPI-CIBA section 5.2.2 requires signed backchannel requests (CIBA 7.1.1); plain parameters lack the
    // request parameter, which CIBA Core 1.0 section 13 answers invalid_request.
    [Fact]
    public async Task FetchAsync_PlainParametersOfAClientHeldToFapi1Advanced_AreInvalidRequest()
    {
        const ClientSecurityProfile profile = ClientSecurityProfile.Fapi1Advanced;
        var outer = new BackChannelAuthenticationRequest { Scope = [Scopes.OpenId], LoginHint = "end-user" };
        var client = new ClientInfo("client-1") { SecurityProfile = profile };

        var fetcher = new Mock<IRequestObjectFetcher>(MockBehavior.Strict);

        var result = await new RequestObjectFetchAdapter(fetcher.Object, Mock.Of<IJwtAlgorithmsProvider>())
            .FetchAsync(SingleIssuer.Tenant, client, outer);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // The tenant's default profile is a floor, so a client naming none is still held to it.
    [Fact]
    public async Task FetchAsync_PlainParametersAtATenantRequiringSignedRequests_AreInvalidRequest()
    {
        var outer = new BackChannelAuthenticationRequest { Scope = [Scopes.OpenId], LoginHint = "end-user" };
        var client = new ClientInfo("client-1");
        var tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant();

        var fetcher = new Mock<IRequestObjectFetcher>(MockBehavior.Strict);

        var result = await new RequestObjectFetchAdapter(fetcher.Object, Mock.Of<IJwtAlgorithmsProvider>())
            .FetchAsync(tenant, client, outer);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // CIBA Core 1.0 section 7.2 validates a JWT only "If the authentication request is signed", and FAPI 2.0 has
    // no CIBA clause: its signed-request profiles concern the PAR request object, so plain parameters pass.
    [Theory]
    [InlineData(null)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    public async Task FetchAsync_PlainParametersOfAClientNotHeldToSignedRequests_AreFetched(
        ClientSecurityProfile? profile)
    {
        var outer = new BackChannelAuthenticationRequest { Scope = [Scopes.OpenId], LoginHint = "end-user" };
        var client = new ClientInfo("client-1") { SecurityProfile = profile };

        var fetcher = new Mock<IRequestObjectFetcher>(MockBehavior.Strict);
        fetcher
            .Setup(f => f.FetchAsync(
                TestTenant.Matched, client, outer, null,
                It.IsAny<Func<ClientInfo, string?>>(), It.IsAny<string[]>(), It.IsAny<Func<JsonWebToken, string?>>()))
            .ReturnsAsync(outer);

        var result = await new RequestObjectFetchAdapter(fetcher.Object, Mock.Of<IJwtAlgorithmsProvider>())
            .FetchAsync(SingleIssuer.Tenant, client, outer);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(outer, value);
    }
}
