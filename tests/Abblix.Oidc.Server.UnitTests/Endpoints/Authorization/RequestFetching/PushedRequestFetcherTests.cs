// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.RequestFetching;

// RFC 9126 section 6: require_pushed_authorization_requests binds a flagged client without a server-wide rule.
public class PushedRequestFetcherTests
{
    private readonly Mock<IAuthorizationRequestStorage> _storage = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> _clientInfoProvider = new(MockBehavior.Strict);

    // No flow has ended unless a test says so
    private readonly Mock<IConsumedRequestUriRegistry> _consumedRequestUris = new();

    private PushedRequestFetcher CreateFetcher(bool serverWideRequirement = false)
    {
        var snapshot = new Mock<IOptionsSnapshot<OidcOptions>>();
        snapshot
            .Setup(s => s.Value)
            .Returns(new OidcOptions { RequirePushedAuthorizationRequests = serverWideRequirement });

        return new PushedRequestFetcher(
            snapshot.Object,
            _storage.Object,
            _consumedRequestUris.Object);
    }

    private static AuthorizationRequest CreateRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
        ResponseType = [ResponseTypes.Code],
        RedirectUri = TestConstants.DefaultRedirectUri,
        Scope = [Scopes.OpenId],
    };

    [Fact]
    public async Task FetchAsync_PageOfEndedFlow_ReturnsInvalidRequestUri()
    {
        var pageUri = new Uri(RequestUrn.Prefix + "page");
        var originUri = new Uri(RequestUrn.Prefix + "pushed");
        _storage
            .Setup(s => s.TryGetAsync(TestTenant.Matched, pageUri, false))
            .ReturnsAsync(CreateRequest() with { OriginRequestUri = originUri });
        _consumedRequestUris.Setup(r => r.IsConsumedAsync(TestTenant.Matched, originUri)).ReturnsAsync(true);

        var result = await CreateFetcher().FetchAsync(SingleIssuer.Tenant, CreateRequest() with { RequestUri = pageUri }, _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestUri, error.Error);
    }

    // RFC 9101 section 6.3, applied to a pushed request by RFC 9126 section 4: the client_id of
    // the authorization request and of the pushed one must be identical.
    [Fact]
    public async Task FetchAsync_PushedByAnotherClient_ReturnsInvalidRequestUri()
    {
        var requestUri = new Uri(RequestUrn.Prefix + "pushed");
        _storage
            .Setup(s => s.TryGetAsync(TestTenant.Matched, requestUri, false))
            .ReturnsAsync(CreateRequest());

        var result = await CreateFetcher().FetchAsync(
            SingleIssuer.Tenant,
            new AuthorizationRequest { ClientId = "another-client", RequestUri = requestUri },
            _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestUri, error.Error);
    }

    // Shows the refusal of another client is about the client and not about the request_uri.
    [Theory]
    [InlineData(TestConstants.DefaultClientId)]
    [InlineData(null)]
    public async Task FetchAsync_PushedBySameClientOrNoneNamed_ReturnsPushedRequest(string? clientId)
    {
        var requestUri = new Uri(RequestUrn.Prefix + "pushed");
        _storage
            .Setup(s => s.TryGetAsync(TestTenant.Matched, requestUri, false))
            .ReturnsAsync(CreateRequest());

        var result = await CreateFetcher().FetchAsync(
            SingleIssuer.Tenant,
            new AuthorizationRequest { ClientId = clientId, RequestUri = requestUri },
            _clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out var request));
        Assert.Equal(TestConstants.DefaultClientId, request.ClientId);
        Assert.Equal(requestUri, request.PushedRequestUri);
    }

    [Fact]
    public async Task FetchAsync_FlaggedClientWithoutPushedRequest_ReturnsError()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId)
            {
                RequirePushedAuthorizationRequests = true,
            });

        var result = await CreateFetcher().FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task FetchAsync_UnflaggedClientWithoutPushedRequest_PassesThrough()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));

        var request = CreateRequest();
        var result = await CreateFetcher().FetchAsync(SingleIssuer.Tenant, request, _clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out var passed));
        Assert.Same(request, passed);
    }

    [Fact]
    public async Task FetchAsync_ServerWideRequirement_ReturnsErrorWithoutClientLookup()
    {
        var result = await CreateFetcher(serverWideRequirement: true).FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        _clientInfoProvider.Verify(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    // FAPI 2.0 imposes PAR, so a client leaving require_pushed_authorization_requests unset cannot opt out.
    [Fact]
    public async Task FetchAsync_Fapi2ClientWithoutPushedRequest_ReturnsError()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.Fapi2,
            });

        var result = await CreateFetcher().FetchAsync(SingleIssuer.Tenant, CreateRequest(), _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task FetchAsync_GlobalDefaultFapi2_ImposesPushedRequestOnUnprofiledClient()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));

        var result = await CreateFetcher()
            .FetchAsync(new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), CreateRequest(), _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // A None profile does not lift a server-wide FAPI 2.0 default: the profile requires PAR of every client.
    [Fact]
    public async Task FetchAsync_ExplicitNoneUnderGlobalDefaultFapi2_StillRefuses()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.None,
            });

        var request = CreateRequest();
        var result = await CreateFetcher().FetchAsync(new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), request, _clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }
}
