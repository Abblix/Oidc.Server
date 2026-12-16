// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

public class RegistrationAccessTokenServiceTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private static readonly DateTimeOffset IssuedAt = new(2026, 3, 12, 10, 0, 0, TimeSpan.Zero);
    private const string ClientId = "managed-client";
    private const string TokenId = "jti-1";

    private readonly Mock<IAuthServiceJwtFormatter> _jwtFormatter;
    private readonly RegistrationAccessTokenService _service;

    public RegistrationAccessTokenServiceTests()
    {
        _jwtFormatter = new Mock<IAuthServiceJwtFormatter>(MockBehavior.Strict);

        _service = new RegistrationAccessTokenService(
            _jwtFormatter.Object,
            SingleIssuer.LicensedCatalog,
            Options.Create(new OidcOptions()));
    }

    private async Task<JsonWebToken> IssueAsync()
    {
        JsonWebToken? captured = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, t, _, _) => captured = t)
            .ReturnsAsync("formatted-jwt");

        await _service.IssueTokenAsync(SingleIssuer.Tenant, ClientId, IssuedAt, TimeSpan.FromDays(30), TokenId);

        Assert.NotNull(captured);
        return captured;
    }

    // The audience names this server, which reads the token: the client presents it and never opens it.
    [Fact]
    public async Task IssueToken_ShouldSetAudienceToIssuer()
    {
        var token = await IssueAsync();

        Assert.Equal([Issuer], token.Payload.Audiences.ToArray());
    }

    // The subject names the registration, and the validator binds against it, so a token manages no other.
    [Fact]
    public async Task IssueToken_ShouldNameTheManagedClientInTheSubject()
    {
        var token = await IssueAsync();

        Assert.Equal(ClientId, token.Payload.Subject);
        Assert.Equal(Issuer, token.Payload.Issuer);
        Assert.Equal(JwtTypes.RegistrationAccessToken, token.Header.Type);
        Assert.Equal(TokenId, token.Payload.JwtId);
    }
}
