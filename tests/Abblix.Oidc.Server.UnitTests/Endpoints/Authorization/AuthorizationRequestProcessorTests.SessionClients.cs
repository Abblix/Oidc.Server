// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    // The session's logout reads this record.
    [Fact]
    public async Task ProcessAsync_ShouldRecordTheClientForItsSession()
    {
        var request = CreateRequest();
        var session = CreateAuthSession();
        SetupSuccessfulAuthCodeFlow(request, session, CreateConsents());

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        _sessionClients.Verify(
            r => r.AddClientAsync(TestTenant.Matched, session.SessionId, request.ClientInfo.ClientId, It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // Recorded first, so a store that refuses the record fails the request before anything is issued.
    [Fact]
    public async Task ProcessAsync_ShouldRecordTheClientBeforeIssuingTheCode()
    {
        var request = CreateRequest();
        var session = CreateAuthSession();
        SetupSuccessfulAuthCodeFlow(request, session, CreateConsents());

        var order = new List<string>();
        _sessionClients
            .Setup(r => r.AddClientAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Callback(() => order.Add("recorded"))
            .Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .Callback(() => order.Add("issued"))
            .ReturnsAsync("code");

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(["recorded", "issued"], order);
    }

    [Fact]
    public async Task ProcessAsync_ShouldNameTheClientsRecordedForTheSession()
    {
        var request = CreateRequest();
        var session = CreateAuthSession();
        SetupSuccessfulAuthCodeFlow(request, session, CreateConsents());
        _sessionClients
            .Setup(r => r.GetClientsAsync(TestTenant.Matched, session.SessionId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(["recorded-earlier", request.ClientInfo.ClientId]);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var authenticated = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Equal(["recorded-earlier", request.ClientInfo.ClientId], authenticated.AffectedClientIds);
    }

    [Fact]
    public async Task ProcessAsync_WithConsentPending_ShouldNotRecordTheClient()
    {
        var request = CreateRequest();
        var session = CreateAuthSession();
        var consents = CreateConsents(pendingScopes: [new ScopeDefinition(Scopes.OpenId)]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<ConsentRequired>(result);
        _sessionClients.Verify(
            r => r.AddClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }
}
