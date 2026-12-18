// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

// RFC 7591: a registration the store did not keep, raced under the same id or under an id the settings
// configure, is refused as a taken id is, with no credentials.
public class RegisterClientRequestProcessorTests
{
    private readonly Mock<IClientInfoManager> _clients = new(MockBehavior.Strict);
    private readonly Mock<IRegistrationAccessTokenService> _tokens = new(MockBehavior.Loose);
    private readonly CapturingLogger<RegisterClientRequestProcessor> _logger = new();

    private RegisterClientRequestProcessor Processor() => Processor(_clients.Object);

    private RegisterClientRequestProcessor Processor(
        IClientInfoManager clients,
        NewClientOptions? newClients = null,
        OidcOptions? settings = null)
    {
        var credentials = new Mock<IClientCredentialFactory>(MockBehavior.Strict);
        credentials
            .Setup(c => c.Create(It.IsAny<string>(), "client-1"))
            .Returns(new ClientCredentials("client-1", "secret", null, null));

        var tokenIds = new Mock<ITokenIdGenerator>(MockBehavior.Strict);
        tokenIds.Setup(g => g.GenerateTokenId()).Returns("jti-1");

        _tokens
            .Setup(s => s.IssueTokenAsync(
                TestTenant.Matched,
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ReturnsAsync("registration-access-token");

        return new RegisterClientRequestProcessor(
            _logger,
            credentials.Object, clients, TimeProvider.System, tokenIds.Object, _tokens.Object,
            Mock.Of<IClientSecretEncryptor>(),
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == WithNewClients(settings, newClients)));
    }

    private static OidcOptions WithNewClients(OidcOptions? settings, NewClientOptions? newClients)
    {
        var options = settings ?? new OidcOptions();
        if (newClients is not null)
            options.NewClientOptions = newClients;

        return options;
    }

    private static ValidClientRegistrationRequest Request() => new(
        new ClientRegistrationRequest
        {
            ClientId = "client-1",
            RedirectUris = [new Uri("https://client.example.com/cb")],
        },
        SectorIdentifier: null);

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
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var settings = new OidcOptions
        {
            RequireInitialAccessToken = requireInitialAccessToken,
            SoftwareStatement =
            {
                RequireSoftwareStatement = requireSoftwareStatement,
                TrustedIssuers = trustedIssuer ? [new TrustedIssuer { Issuer = "https://statements.example.com", JwksUri = new Uri("https://statements.example.com/jwks") }] : [],
            },
        };

        await Processor(_clients.Object, settings: settings).ProcessAsync(SingleIssuer.Tenant, Request());
        settings.RequireInitialAccessToken = !requireInitialAccessToken;

        Assert.Equal(expected, stored!.ClientInfo.Trust);
    }

    [Fact]
    public async Task ARegistrationTheStoreKeeps_IsAnsweredWithItsToken()
    {
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.Is<RegisteredClient>(r =>
                r.ClientInfo.ClientId == "client-1" && r.RegistrationAccessTokenId == "jti-1")))
            .ReturnsAsync(true);

        var result = await Processor().ProcessAsync(SingleIssuer.Tenant, Request());

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal("client-1", response.ClientId);
        _tokens.Verify(
            s => s.IssueTokenAsync(TestTenant.Matched, "client-1", It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), "jti-1"),
            Times.Once);
    }

    // RFC 7591 section 2: a client naming no scope may request the host's default set, which the response states.
    [Theory]
    [InlineData(null, "read")]
    [InlineData("write", "write")]
    public async Task AClientRegisteringWithoutScope_MayRequestTheHostsDefaultSet(string? named, string allowed)
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var request = new ValidClientRegistrationRequest(
            new ClientRegistrationRequest
            {
                ClientId = "client-1",
                RedirectUris = [new Uri("https://client.example.com/cb")],
                Scope = named is null ? null : [named],
            },
            SectorIdentifier: null);

        var result = await Processor(_clients.Object, new NewClientOptions { Scope = ["read"] })
            .ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal((string[])[allowed], stored!.ClientInfo.AllowedScopes);
        Assert.Equal((string[])[allowed], response.Metadata.Scope);
    }

    // The settings are read as a client registers, so a configuration reload decides the next registration.
    [Fact]
    public async Task ARegistration_TakesTheSettingsInForceWhenItIsMade()
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var settings = new OidcOptions { NewClientOptions = new NewClientOptions { Scope = ["read"] } };
        var processor = Processor(_clients.Object, settings: settings);

        settings.NewClientOptions = new NewClientOptions { Scope = ["write"] };
        await processor.ProcessAsync(SingleIssuer.Tenant, Request());

        Assert.Equal((string[])["write"], stored!.ClientInfo.AllowedScopes);
    }

    // Registration metadata has no member for assertion audiences, and a FAPI 2.0 tenant gives the issuer alone.
    [Theory]
    [InlineData(ClientSecurityProfile.None, ClientAssertionAudiences.Issuer, ClientAssertionAudiences.Issuer)]
    [InlineData(ClientSecurityProfile.None, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint | ClientAssertionAudiences.AllowArray, ClientAssertionAudiences.Issuer)]
    public async Task ARegisteredClient_TakesTheAssertionAudiencesTheHostGrantsNewClients(
        ClientSecurityProfile profile, ClientAssertionAudiences granted, ClientAssertionAudiences taken)
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        var result = await Processor(_clients.Object, new NewClientOptions { ClientAssertionAudiences = granted })
            .ProcessAsync(tenant, Request());

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(taken, stored!.ClientInfo.ClientAssertionAudiences);
    }

    // A client_secret_jwt secret is kept hashed and encrypted, never in clear: its assertion is verified with it.
    [Fact]
    public async Task AClientSecretJwtClient_IsStoredWithoutItsSecretInTheClear()
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var request = new ValidClientRegistrationRequest(
            new ClientRegistrationRequest
            {
                ClientId = "client-1",
                RedirectUris = [new Uri("https://client.example.com/cb")],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            },
            SectorIdentifier: null);

        Assert.True((await Processor().ProcessAsync(SingleIssuer.Tenant, request)).TryGetSuccess(out _));

        var secret = Assert.Single(stored!.ClientInfo.ClientSecrets!);
        Assert.Null(secret.Value);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARegisteredClient_TakesTheHostsGrantOfOfflineAccessBesideAUserAgentAccessToken(bool granted)
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);

        await Processor(_clients.Object, new NewClientOptions { AllowOfflineAccessWithUserAgentAccessToken = granted })
            .ProcessAsync(SingleIssuer.Tenant, Request());

        Assert.Equal(granted, stored!.ClientInfo.AllowOfflineAccessWithUserAgentAccessToken);
    }

    [Theory]
    [InlineData(OfflineAccess.ConsentRequired, null, OfflineAccess.ConsentRequired)]
    [InlineData(OfflineAccess.Allowed, null, OfflineAccess.Allowed)]
    [InlineData(OfflineAccess.Disabled, null, OfflineAccess.Disabled)]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.ConsentRequired, OfflineAccess.ConsentRequired)]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.Disabled, OfflineAccess.Disabled)]
    public async Task ARegisteredClient_TakesTheHostsOfflineAccessUnlessItStatesOne(
        OfflineAccess granted, OfflineAccess? stated, OfflineAccess expected)
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var model = new ClientRegistrationRequest
        {
            ClientId = "client-1",
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };
        if (stated is { } value)
            model = model with { OfflineAccess = value };

        await Processor(_clients.Object, new NewClientOptions { OfflineAccess = granted })
            .ProcessAsync(SingleIssuer.Tenant, new ValidClientRegistrationRequest(model, SectorIdentifier: null));

        Assert.Equal(expected, stored!.ClientInfo.OfflineAccess);
    }

    [Fact]
    public async Task ARegistrationTheStoreDoesNotKeep_IsRefused()
    {
        _clients.Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>())).ReturnsAsync(false);

        var result = await Processor().ProcessAsync(SingleIssuer.Tenant, Request());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        var entry = Assert.Single(_logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(LogEvents.DynamicClientManagement.RegisterClientRequestProcessor.RegistrationNotKept, entry.EventId.Id);
    }

    [Fact]
    public async Task ATokenThatCannotBeIssued_LeavesNoClientStored()
    {
        var processor = Processor();
        _tokens
            .Setup(s => s.IssueTokenAsync(
                TestTenant.Matched,
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ThrowsAsync(new InvalidOperationException("no signing key"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => processor.ProcessAsync(SingleIssuer.Tenant, Request()));

        _clients.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task TheSecondOfTwoRegistrationsUnderOneId_IsRefusedByTheStore()
    {
        var store = new ReloadableClientInfoStorage(
            NullLogger<ReloadableClientInfoStorage>.Instance,
            SingleIssuer.Catalog,
            SingleIssuer.LocalOf<Dictionary<string, ClientInfo>>(),
            new IssuerClientRegistrations(
                SingleIssuer.LocalOf<ConcurrentDictionary<string, RegisteredClient>>()));
        var processor = Processor(store);

        Assert.True((await processor.ProcessAsync(SingleIssuer.Tenant, Request())).TryGetSuccess(out _));
        Assert.True((await processor.ProcessAsync(SingleIssuer.Tenant, Request())).TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.Error);
        Assert.NotNull(await store.TryFindRegisteredClientAsync(SingleIssuer.Tenant, "client-1"));
    }

    [Fact]
    public async Task TheTrustOfARegistration_IsWhatTheStoreAnswersLater()
    {
        var store = new ReloadableClientInfoStorage(
            NullLogger<ReloadableClientInfoStorage>.Instance,
            SingleIssuer.Catalog,
            SingleIssuer.LocalOf<Dictionary<string, ClientInfo>>(),
            new IssuerClientRegistrations(
                SingleIssuer.LocalOf<ConcurrentDictionary<string, RegisteredClient>>()));
        var settings = new OidcOptions { RequireInitialAccessToken = false };

        Assert.True((await Processor(store, settings: settings).ProcessAsync(SingleIssuer.Tenant, Request())).TryGetSuccess(out _));
        settings.RequireInitialAccessToken = true;

        Assert.True((await store.FindClientAsync(SingleIssuer.Tenant, "client-1")).TryGetSuccess(out var client));
        Assert.Equal(ClientTrust.Untrusted, client.Trust);
    }

    [Fact]
    public async Task ARegisteredClient_TakesTheTokenSettingsTheHostSetsForNewClients()
    {
        RegisteredClient? stored = null;
        _clients
            .Setup(c => c.TryAddClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient client) => stored = client)
            .ReturnsAsync(true);
        var newClients = new NewClientOptions
        {
            AccessTokenExpiresIn = TimeSpan.FromSeconds(37),
            SingleResourceAccessTokens = true,
            RefreshToken = new()
            {
                AbsoluteExpiresIn = TimeSpan.FromHours(3),
                SlidingExpiresIn = null,
                ReusePolicy = RefreshTokenReusePolicy.Rotate,
            },
        };

        var result = await Processor(_clients.Object, newClients).ProcessAsync(SingleIssuer.Tenant, Request());

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(newClients.AccessTokenExpiresIn, stored!.ClientInfo.AccessTokenExpiresIn);
        Assert.True(stored.ClientInfo.SingleResourceAccessTokens);
        Assert.Equal(newClients.RefreshToken, stored.ClientInfo.RefreshToken);
    }

    [Fact]
    public void TheDefaultTokenSettingsForNewClients_AreThoseOfAnyClient()
    {
        var newClients = new NewClientOptions();
        var client = new ClientInfo("client-1");

        Assert.Equal(client.AccessTokenExpiresIn, newClients.AccessTokenExpiresIn);
        Assert.Equal(client.SingleResourceAccessTokens, newClients.SingleResourceAccessTokens);
        Assert.Equal(client.RefreshToken, newClients.RefreshToken);
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, EventId EventId)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, eventId));
    }
}
