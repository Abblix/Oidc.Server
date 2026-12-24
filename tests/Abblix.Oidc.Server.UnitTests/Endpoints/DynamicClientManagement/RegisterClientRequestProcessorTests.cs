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
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

/// <summary>
/// What the server decides about a client as it registers.
/// </summary>
public class RegisterClientRequestProcessorTests
{
    // Trust is decided as the client registers and kept in its record, so a later settings change leaves it.
    [Theory]
    [InlineData(false, false, false, ClientTrust.Untrusted)]
    [InlineData(true, false, false, ClientTrust.Trusted)]
    [InlineData(false, true, true, ClientTrust.Trusted)]
    [InlineData(false, true, false, ClientTrust.Untrusted)]
    [InlineData(false, false, true, ClientTrust.Untrusted)]
    public async Task ARegistration_IsTrustedOnlyWhileRegistrationIsClosed(
        bool requireInitialAccessToken, bool requireSoftwareStatement, bool trustedIssuer, ClientTrust expected)
    {
        var settings = new OidcOptions
        {
            RequireInitialAccessToken = requireInitialAccessToken,
            SoftwareStatement =
            {
                RequireSoftwareStatement = requireSoftwareStatement,
                TrustedIssuers = trustedIssuer
                    ? [new TrustedIssuer
                    {
                        Issuer = "https://statements.example.com",
                        JwksUri = new Uri("https://statements.example.com/jwks"),
                    }]
                    : [],
            },
        };

        var stored = await RegisterAsync(settings);
        settings.RequireInitialAccessToken = !requireInitialAccessToken;

        Assert.Equal(expected, stored.Trust);
    }

    /// <summary>
    /// A client is stored only with a token that can manage it.
    /// </summary>
    [Fact]
    public async Task ATokenThatCannotBeIssued_LeavesNoClientStored()
    {
        var clients = new Mock<IClientInfoManager>();
        var tokenIds = new Mock<IRegistrationAccessTokenStore>();
        var tokens = new Mock<IRegistrationAccessTokenService>();
        tokens
            .Setup(s => s.IssueTokenAsync(
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ThrowsAsync(new InvalidOperationException("no signing key"));
        var processor = new RegisterClientRequestProcessor(
            Mock.Of<IClientCredentialFactory>(factory =>
                factory.Create(It.IsAny<string>(), It.IsAny<string?>()) ==
                new ClientCredentials("client-1", null, null, null)),
            clients.Object,
            TimeProvider.System,
            Mock.Of<ITokenIdGenerator>(generator => generator.GenerateTokenId() == "jti-1"),
            tokens.Object,
            tokenIds.Object);
        var request = new ValidClientRegistrationRequest(
            new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] },
            SectorIdentifier: null);

        await Assert.ThrowsAsync<InvalidOperationException>(() => processor.ProcessAsync(request));

        clients.VerifyNoOtherCalls();
        tokenIds.VerifyNoOtherCalls();
    }

    private static async Task<ClientInfo> RegisterAsync(OidcOptions settings)
    {
        var credentials = new Mock<IClientCredentialFactory>(MockBehavior.Strict);
        credentials
            .Setup(c => c.Create(It.IsAny<string>(), "client-1"))
            .Returns(new ClientCredentials("client-1", "secret", null, null));

        ClientInfo? stored = null;
        var clients = new Mock<IClientInfoManager>(MockBehavior.Strict);
        clients
            .Setup(c => c.AddClientAsync(It.IsAny<ClientInfo>()))
            .Callback((ClientInfo client) => stored = client)
            .Returns(Task.CompletedTask);

        var tokens = new Mock<IRegistrationAccessTokenService>();
        tokens
            .Setup(s => s.IssueTokenAsync(
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ReturnsAsync("registration-access-token");

        var processor = new RegisterClientRequestProcessor(
            credentials.Object,
            clients.Object,
            TimeProvider.System,
            Mock.Of<ITokenIdGenerator>(generator => generator.GenerateTokenId() == "jti-1"),
            tokens.Object,
            Mock.Of<IRegistrationAccessTokenStore>(),
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == settings));

        await processor.ProcessAsync(new ValidClientRegistrationRequest(
            new ClientRegistrationRequest
            {
                ClientId = "client-1",
                RedirectUris = [new Uri("https://client.example.com/cb")],
            },
            SectorIdentifier: null));

        Assert.NotNull(stored);
        return stored;
    }
}
