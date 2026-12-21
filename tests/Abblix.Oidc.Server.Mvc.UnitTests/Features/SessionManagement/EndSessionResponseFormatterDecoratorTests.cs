// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Oidc.Server.Mvc.Features.SessionManagement;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Features.SessionManagement;

public class EndSessionResponseFormatterDecoratorTests
{
    private readonly Mock<IEndSessionResponseFormatter<ActionResult>> _inner = new(MockBehavior.Strict);
    private readonly EndSessionResponseFormatterDecorator _decorator;

    public EndSessionResponseFormatterDecoratorTests()
    {
        var sessionManagement = new Mock<ISessionManagementService>(MockBehavior.Strict);
        sessionManagement.Setup(s => s.Enabled).Returns(true);
        sessionManagement
            .Setup(s => s.GetSessionCookie(
                It.Is<TenantDefinition>(tenant => tenant.Id == "acme"),
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.SessionPersistence>()))
            .Returns(new Cookie("Abblix.SessionId", new Abblix.Oidc.Server.Common.CookieOptions()));

        _inner
            .Setup(f => f.FormatResponseAsync(It.IsAny<EndSessionRequest>(), It.IsAny<Result<IEndSessionResponse, OidcError>>()))
            .ReturnsAsync(new NoContentResult());

        var served = new TenantDefinition { Id = "acme", Issuer = new System.Uri("https://auth.example.com/acme") };
        _decorator = new EndSessionResponseFormatterDecorator(
            _inner.Object,
            sessionManagement.Object,
            Mock.Of<ITenantAccessor>(accessor => accessor.Current == new TenantContext { Tenant = served }));
    }

    // A client's own page watches this cookie to learn that the session is over.
    [Fact]
    public async Task ASessionThatEnded_ClearsTheCookie()
    {
        var result = await _decorator.FormatResponseAsync(
            new EndSessionRequest(),
            new EndSessionSuccess(PostLogoutRedirectUri: null, FrontChannelLogoutRequestUris: []));

        Assert.IsType<ActionResultDecorator>(result);
    }

    // Clearing it on a mere question would tell every watching client that a live session is over.
    [Fact]
    public async Task AQuestionForTheEndUser_LeavesTheCookieAlone()
    {
        var result = await _decorator.FormatResponseAsync(
            new EndSessionRequest(),
            new ConfirmationRequired("the-value-that-asks"));

        Assert.IsNotType<ActionResultDecorator>(result);
    }

    [Fact]
    public async Task ARefusal_LeavesTheCookieAlone()
    {
        var result = await _decorator.FormatResponseAsync(
            new EndSessionRequest(),
            new OidcError(Abblix.Oidc.ErrorCodes.InvalidRequest, "no"));

        Assert.IsNotType<ActionResultDecorator>(result);
    }
}
