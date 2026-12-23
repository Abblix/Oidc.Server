// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Endpoints.EndSession;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

/// <summary>
/// A client the license turns away is still a registered client where nothing is served to it.
/// </summary>
[Collection(nameof(LicenseEnforcementTests))]
public sealed class ClientLimitLookupTests : IDisposable
{
    private static readonly ClientInfo Client = new("turned-away");

    private readonly Mock<IClientInfoProvider> _clients = new();

    public ClientLimitLookupTests()
    {
        _clients.Setup(p => p.TryFindClientAsync(Client.ClientId)).ReturnsAsync(Client);

        TestLicense.ClearChecker();
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = 1,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });
        Assert.NotNull(new ClientInfo("served-first").CheckClientLicense());
        Assert.NotNull(new ClientInfo("served-second").CheckClientLicense());
        Assert.Null(Client.CheckClientLicense());
    }

    public void Dispose() => TestLicense.ResetChecker();

    /// <summary>
    /// An update of its registration is judged against the stored client.
    /// </summary>
    [Fact]
    public async Task An_update_is_judged_against_its_stored_copy()
    {
        ClientInfo? judged = null;
        var steps = new Mock<IClientRegistrationContextValidator>();
        steps
            .Setup(s => s.ValidateAsync(It.IsAny<ClientRegistrationValidationContext>()))
            .Callback((ClientRegistrationValidationContext context) => judged = context.StoredClient)
            .ReturnsAsync((OidcError?)null);

        await new UpdateClientRegistrationValidator(steps.Object, _clients.Object).ValidateAsync(
            new ClientRegistrationRequest
            {
                ClientId = Client.ClientId,
                RedirectUris = [TestConstants.DefaultRedirectUri],
            });

        Assert.Same(Client, judged);
    }

    /// <summary>
    /// The end of a session is told to every client that took part in it.
    /// </summary>
    [Fact]
    public async Task A_logout_is_told_to_it()
    {
        var session = new AuthSession("subject", "session", DateTimeOffset.UtcNow, "local");
        session.AffectedClientIds.Add(Client.ClientId);
        var sessions = new Mock<IAuthSessionService>();
        sessions.Setup(s => s.AuthenticateAsync()).ReturnsAsync(session);
        var notifier = new Mock<ILogoutNotifier>();
        var processor = new EndSessionRequestProcessor(
            NullLogger<EndSessionRequestProcessor>.Instance,
            sessions.Object,
            Mock.Of<IIssuerProvider>(p => p.GetIssuer() == TestLicense.Issuer),
            _clients.Object,
            notifier.Object,
            Mock.Of<ITokenRevoker>(),
            Options.Create(new OidcOptions()));

        var result = await processor.ProcessAsync(new ValidEndSessionRequest(new EndSessionRequest(), null));

        Assert.True(result.TryGetSuccess(out _));
        notifier.Verify(n => n.NotifyClientAsync(Client, It.IsAny<LogoutContext>()), Times.Once);
    }
}
