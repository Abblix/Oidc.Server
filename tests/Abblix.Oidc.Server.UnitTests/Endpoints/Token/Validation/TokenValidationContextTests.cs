// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

public class TokenValidationContextTests
{
    private static TokenValidationContext Unfilled() => new(new TokenRequest(), new ClientRequest()) { Clients = Mock.Of<IClientInfoProvider>() };

    // The sender-constraint checks read the grant for its proof key (RFC 9449) or certificate (RFC 8705), so an unset
    // one must fail loudly: read as "nothing committed" it would let a bound token be redeemed without either
    [Fact]
    public void AnUnsetAuthorizedGrantIsRefusedByName()
    {
        var context = Unfilled();

        var error = Assert.Throws<InvalidOperationException>(() => context.AuthorizedGrant);
        Assert.Contains(nameof(TokenValidationContext.AuthorizedGrant), error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnsetClientInfoIsRefusedByName()
    {
        var context = Unfilled();

        var error = Assert.Throws<InvalidOperationException>(() => context.ClientInfo);
        Assert.Contains(nameof(TokenValidationContext.ClientInfo), error.Message, StringComparison.Ordinal);
    }
}
