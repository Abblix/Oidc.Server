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
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.RequestFetching;

// The request object passed by reference (RFC 9101 section 5.2).
public class RequestUriFetcherTests
{
    // RFC 9101 section 5 makes client_id REQUIRED beside request_uri, so it is refused before any fetch.
    [Fact]
    public async Task ARequestUriWithoutAnOuterClientId_IsAnInvalidRequest()
    {
        var fetcher = new RequestUriFetcher(
            NullLogger<RequestUriFetcher>.Instance,
            new Mock<ISecureHttpFetcher>(MockBehavior.Strict).Object);

        var result = await fetcher.FetchAsync(
            SingleIssuer.Tenant,
            new AuthorizationRequest { RequestUri = new Uri("https://client.example.com/request.jwt") },
            new Mock<IClientInfoProvider>(MockBehavior.Strict).Object);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // A request object served as a file may end in a line break, which is not part of the token.
    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public async Task AFetchedRequestObjectEndingInALineBreak_IsPassedOnWithoutIt(string ending)
    {
        var requestUri = new Uri("https://client.example.com/request.jwt");
        var clients = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        clients
            .Setup(provider => provider.FindClientAsync(It.IsAny<TenantDefinition>(), "client"))
            .ReturnsAsync(new ClientInfo("client") { RequestUris = [requestUri] });
        var http = new Mock<ISecureHttpFetcher>(MockBehavior.Strict);
        http
            .Setup(fetcher => fetcher.FetchAsync<string>(requestUri, false))
            .ReturnsAsync("header.payload.signature" + ending);
        var fetcher = new RequestUriFetcher(NullLogger<RequestUriFetcher>.Instance, http.Object);

        var result = await fetcher.FetchAsync(
            SingleIssuer.Tenant,
            new AuthorizationRequest { ClientId = "client", RequestUri = requestUri },
            clients.Object);

        Assert.True(result.TryGetSuccess(out var request));
        Assert.Equal("header.payload.signature", request.Request);
    }
}
