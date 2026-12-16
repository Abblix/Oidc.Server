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
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

// RFC 7592 sections 2.1 and 3: the read response carries the full registered metadata, as the update one does.
public class ReadClientRequestProcessorTests
{
    private const string TokenId = "jti-presented";

    private readonly Mock<IRegistrationAccessTokenService> _tokenService = new(MockBehavior.Loose);

    private ReadClientRequestProcessor CreateProcessor()
    {
        _tokenService
            .Setup(s => s.IssueTokenAsync(
                TestTenant.Matched,
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ReturnsAsync("registration-access-token");

        return new ReadClientRequestProcessor(
            _tokenService.Object, TimeProvider.System, Mock.Of<IClientSecretEncryptor>());
    }

    // The reply token carries the jti the request authenticated with: a rotation racing the read may have changed
    // the stored one.
    [Fact]
    public async Task Read_IssuesTheTokenUnderTheJtiTheRequestWasAuthenticatedWith()
    {
        var processor = CreateProcessor();
        var request = new ValidClientRequest(new ClientRequest(), new RegisteredClient(new ClientInfo("client-1"), TokenId));

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        _tokenService.Verify(s => s.IssueTokenAsync(
            TestTenant.Matched,
            "client-1", It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), TokenId), Times.Once);
    }

    [Fact]
    public async Task Read_ResponseEchoesDpopAuthorizationDetailsAndTokenExchangeAllowlists()
    {
        var processor = CreateProcessor();
        var client = new ClientInfo("client-1")
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            RequireDPoP = true,
            AuthorizationDetailsTypes = ["payment_initiation"],
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
            TokenExchangeAllowedAudiences = ["https://api.example.com"],
        };
        var request = new ValidClientRequest(new ClientRequest(), new RegisteredClient(client, TokenId));

        var result = await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.True(response.DpopBoundAccessTokens);
        Assert.Equal(["payment_initiation"], response.AuthorizationDetailsTypes!);
        Assert.Equal(
            [new Uri(TokenExchangeTokenTypes.AccessToken)],
            response.TokenExchangeSubjectTokenTypes!);
        Assert.Equal(["https://api.example.com"], response.TokenExchangeAudiences!);
    }
}
