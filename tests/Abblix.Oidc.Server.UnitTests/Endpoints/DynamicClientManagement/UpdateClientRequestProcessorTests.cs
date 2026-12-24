// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

public class UpdateClientRequestProcessorTests
{
    private static (UpdateClientRequestProcessor processor, Mock<IClientInfoManager> manager,
        Mock<IRegistrationAccessTokenService> tokenService, Mock<ITokenIdGenerator> idGenerator)
        CreateProcessor(
            Action<RegisteredClient> onSave,
            bool registrationHeld = true,
            NewClientOptions? newClients = null,
            OidcOptions? settings = null)
    {
        var options = settings ?? new OidcOptions { NewClientOptions = newClients ?? new NewClientOptions() };
        var clientInfoManager = new Mock<IClientInfoManager>(MockBehavior.Strict);
        clientInfoManager
            .Setup(m => m.TryUpdateClientAsync(TestTenant.Matched, It.IsAny<RegisteredClient>(), It.IsAny<RegisteredClient>()))
            .Callback((TenantDefinition _, RegisteredClient _, RegisteredClient updated) => onSave(updated))
            .ReturnsAsync(registrationHeld);

        var tokenService = new Mock<IRegistrationAccessTokenService>(MockBehavior.Loose);
        tokenService
            .Setup(s => s.IssueTokenAsync(
                TestTenant.Matched,
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ReturnsAsync("registration-access-token");

        var idGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);

        var processor = new UpdateClientRequestProcessor(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<UpdateClientRequestProcessor>.Instance,
            clientInfoManager.Object, tokenService.Object, idGenerator.Object, TimeProvider.System,
            Mock.Of<IClientSecretEncryptor>(),
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == options));

        return (processor, clientInfoManager, tokenService, idGenerator);
    }

    // The trust a client was registered with is no registration metadata, so an update keeps it.
    [Theory]
    [InlineData(ClientTrust.Trusted)]
    [InlineData(ClientTrust.Untrusted)]
    public async Task AnUpdate_KeepsTheTrustTheClientWasRegisteredWith(ClientTrust trust)
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(c => saved = c.ClientInfo);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var existing = new RegisteredClient(new ClientInfo("client-1") { Trust = trust }, "jti-current");
        var request = new ValidUpdateClientRequest(new UpdateClientRequest(new ClientRequest(), model), existing, model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(trust, saved!.Trust);
    }

    [Fact]
    public async Task Update_PreservesAllowedScopes()
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(c => saved = c.ClientInfo);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            Scope = [Scopes.OpenId, Scopes.Profile],
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(saved);
        Assert.Equal(model.Scope, saved.AllowedScopes);
    }

    // An update replaces the metadata whole, so an omitted scope takes the host's default set
    // (RFC 7591 section 2, RFC 7592 section 2.2).
    [Fact]
    public async Task AnUpdateWithoutScope_TakesTheHostsDefaultSet()
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(
            c => saved = c.ClientInfo, newClients: new NewClientOptions { Scope = [Scopes.Profile] });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal((string[])[Scopes.Profile], saved!.AllowedScopes);
    }

    // The settings are read as an update is built, so a configuration reload decides the next update.
    [Fact]
    public async Task AnUpdate_TakesTheSettingsInForceWhenItIsMade()
    {
        ClientInfo? saved = null;
        var settings = new OidcOptions { NewClientOptions = new NewClientOptions { Scope = [Scopes.Profile] } };
        var (processor, _, _, idGenerator) = CreateProcessor(c => saved = c.ClientInfo, settings: settings);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        settings.NewClientOptions = new NewClientOptions { Scope = [Scopes.Email] };
        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal((string[])[Scopes.Email], saved!.AllowedScopes);
    }

    // An update builds the client anew, so it takes what the host grants new clients again.
    [Theory]
    [InlineData(ClientSecurityProfile.None, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer)]
    public async Task AnUpdate_TakesTheAssertionAudiencesTheHostGrantsNewClients(
        ClientSecurityProfile profile, ClientAssertionAudiences taken)
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(
            c => saved = c.ClientInfo,
            newClients: new NewClientOptions
            {
                ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray,
            });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant(), request);

        Assert.Equal(taken, saved!.ClientAssertionAudiences);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnUpdate_TakesTheHostsGrantOfOfflineAccessBesideAUserAgentAccessToken(bool granted)
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(
            c => saved = c.ClientInfo,
            newClients: new NewClientOptions { AllowOfflineAccessWithUserAgentAccessToken = granted });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(granted, saved!.AllowOfflineAccessWithUserAgentAccessToken);
    }

    [Theory]
    [InlineData(OfflineAccess.Allowed, null, OfflineAccess.Allowed)]
    [InlineData(OfflineAccess.ConsentRequired, null, OfflineAccess.ConsentRequired)]
    [InlineData(OfflineAccess.Allowed, OfflineAccess.ConsentRequired, OfflineAccess.ConsentRequired)]
    public async Task AnUpdate_TakesTheHostsOfflineAccessUnlessItStatesOne(
        OfflineAccess granted, OfflineAccess? stated, OfflineAccess expected)
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(
            c => saved = c.ClientInfo,
            newClients: new NewClientOptions { OfflineAccess = granted });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        if (stated is { } value)
            model = model with { OfflineAccess = value };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(expected, saved!.OfflineAccess);
    }

    // The host gave these to a client that authenticates, and a public one is known by nothing but its identifier.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.None, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.PrivateKeyJwt, true)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, true)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.PrivateKeyJwt, true)]
    public async Task AnUpdate_TakesWhatTheHostAllowedOnlyFromAClientBecomingPublic(
        string storedMethod, string updatedMethod, bool kept)
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(c => saved = c.ClientInfo);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var stored = new ClientInfo("client-1")
        {
            TokenEndpointAuthMethod = storedMethod,
            PlainPkceAllowed = true,
            CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.Any,
        };
        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            TokenEndpointAuthMethod = updatedMethod,
        };

        await processor.ProcessAsync(SingleIssuer.Tenant, new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), new RegisteredClient(stored, "jti-current"), model));

        Assert.Equal(kept, saved!.PlainPkceAllowed);
        Assert.Equal(
            kept ? CrossClientSubjectTokenExchange.Any : CrossClientSubjectTokenExchange.Refused,
            saved.CrossClientSubjectTokenExchange);
    }

    // RFC 7592 section 2.2 replaces the client metadata, and these are not metadata. Token lifetimes went to the
    // client at registration, so ones changed since leave it as it is.
    [Fact]
    public async Task AnUpdate_KeepsWhatTheHostSetOnTheClient()
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(
            c => saved = c.ClientInfo,
            newClients: new NewClientOptions
            {
                AccessTokenExpiresIn = TimeSpan.FromSeconds(31),
                SingleResourceAccessTokens = false,
                RefreshToken = new() { AbsoluteExpiresIn = TimeSpan.FromHours(5) },
            });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var hostSet = new ClientInfo("client-1")
        {
            SecurityProfile = ClientSecurityProfile.Fapi2,
            PlainPkceAllowed = true,
            AuthorizationCodeExpiresIn = TimeSpan.FromSeconds(17),
            AccessTokenExpiresIn = TimeSpan.FromSeconds(19),
            SingleResourceAccessTokens = true,
            RefreshToken = new() { AbsoluteExpiresIn = TimeSpan.FromHours(2), SlidingExpiresIn = null },
            IdentityTokenExpiresIn = TimeSpan.FromSeconds(23),
            LogoutTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            ForceUserClaimsInIdentityToken = true,
            ForceAuthorizationDetailsInIdentityToken = true,
            ResourceLocations = [new Uri("https://payments.example.com/")],
            CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.AddressedToClient,
            AllowCrossClientIntrospection = true,
            ParseLoginHintTokenAsJwt = false,
            DefaultScope = [Scopes.Profile],
            RequireScope = true,
            ExpiresAfter = TimeSpan.FromDays(3),
            BackChannelLogout = new(new Uri("https://client.example.com/logout"))
            {
                LogoutTokenExpiresIn = TimeSpan.FromSeconds(29),
            },
        };
        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            BackChannelLogoutUri = new Uri("https://client.example.com/logout"),
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), new RegisteredClient(hostSet, "jti-current"), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(saved);
        Assert.Equal(hostSet.SecurityProfile, saved.SecurityProfile);
        Assert.Equal(hostSet.PlainPkceAllowed, saved.PlainPkceAllowed);
        Assert.Equal(hostSet.AuthorizationCodeExpiresIn, saved.AuthorizationCodeExpiresIn);
        Assert.Equal(hostSet.AccessTokenExpiresIn, saved.AccessTokenExpiresIn);
        Assert.Equal(hostSet.SingleResourceAccessTokens, saved.SingleResourceAccessTokens);
        Assert.Equal(hostSet.RefreshToken, saved.RefreshToken);
        Assert.Equal(hostSet.IdentityTokenExpiresIn, saved.IdentityTokenExpiresIn);
        Assert.Equal(hostSet.LogoutTokenSignedResponseAlgorithm, saved.LogoutTokenSignedResponseAlgorithm);
        Assert.Equal(hostSet.ForceUserClaimsInIdentityToken, saved.ForceUserClaimsInIdentityToken);
        Assert.Equal(
            hostSet.ForceAuthorizationDetailsInIdentityToken, saved.ForceAuthorizationDetailsInIdentityToken);
        Assert.Equal(hostSet.ResourceLocations, saved.ResourceLocations);
        Assert.Equal(hostSet.CrossClientSubjectTokenExchange, saved.CrossClientSubjectTokenExchange);
        Assert.Equal(hostSet.AllowCrossClientIntrospection, saved.AllowCrossClientIntrospection);
        Assert.Equal(hostSet.ParseLoginHintTokenAsJwt, saved.ParseLoginHintTokenAsJwt);
        Assert.Equal(hostSet.DefaultScope, saved.DefaultScope);
        Assert.Equal(hostSet.RequireScope, saved.RequireScope);
        Assert.Equal(hostSet.ExpiresAfter, saved.ExpiresAfter);
        Assert.Equal(hostSet.BackChannelLogout.LogoutTokenExpiresIn, saved.BackChannelLogout?.LogoutTokenExpiresIn);
    }

    [Fact]
    public async Task AnUpdate_AdmitsTheAssertionAudiencesTheClientsOwnProfileAdmits()
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(
            c => saved = c.ClientInfo,
            newClients: new NewClientOptions
            {
                ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray,
            });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var held = new RegisteredClient(
            new ClientInfo("client-1") { SecurityProfile = ClientSecurityProfile.Fapi2 }, "jti-current");
        var request = new ValidUpdateClientRequest(new UpdateClientRequest(new ClientRequest(), model), held, model);

        await processor.ProcessAsync(
            new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.None }.ToTenant(), request);

        Assert.Equal(ClientAssertionAudiences.Issuer, saved!.ClientAssertionAudiences);
    }

    // RFC 7592 section 2.2 replaces the metadata whole, so every response algorithm the register path maps must be
    // mapped on update too, or it is reset to the default.
    [Fact]
    public async Task Update_PreservesSignedAndIntrospectionResponseAlgorithms()
    {
        ClientInfo? saved = null;
        var (processor, _, _, idGenerator) = CreateProcessor(c => saved = c.ClientInfo);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");

        // Each value differs from its ClientInfo default, so a reset to the default shows.
        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            IdTokenSignedResponseAlg = SigningAlgorithms.PS256,
            UserInfoSignedResponseAlg = SigningAlgorithms.RS256,
            IntrospectionSignedResponseAlg = SigningAlgorithms.RS256,
            IntrospectionEncryptedResponseAlg = "RSA-OAEP",
            IntrospectionEncryptedResponseEnc = "A128CBC-HS256",
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(saved);
        Assert.Equal(SigningAlgorithms.PS256, saved.IdentityTokenSignedResponseAlgorithm);
        Assert.Equal(SigningAlgorithms.RS256, saved.UserInfoSignedResponseAlgorithm);
        Assert.Equal(SigningAlgorithms.RS256, saved.IntrospectionSignedResponseAlgorithm);
        Assert.Equal("RSA-OAEP", saved.IntrospectionEncryptedResponseAlgorithm);
        Assert.Equal("A128CBC-HS256", saved.IntrospectionEncryptedResponseEncryption);
    }

    // RFC 7592 section 5: the validator binds a token to the client's jti, so rotating it invalidates earlier ones.
    [Fact]
    public async Task Update_RotatesRegistrationAccessTokenId()
    {
        RegisteredClient? saved = null;
        var (processor, _, tokenService, idGenerator) = CreateProcessor(client => saved = client);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("rotated-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal("rotated-jti", saved?.RegistrationAccessTokenId);
        tokenService.Verify(
            s => s.IssueTokenAsync(TestTenant.Matched, "client-1", It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), "rotated-jti"),
            Times.Once);
    }

    [Fact]
    public async Task Update_OfARegistrationNoLongerHeld_ReturnsInvalidToken()
    {
        var (processor, _, _, idGenerator) = CreateProcessor(_ => { }, registrationHeld: false);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("rotated-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        var result = await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
    }

    // A token that cannot be issued must not rotate away the one the client holds.
    [Fact]
    public async Task Update_WhoseTokenCannotBeIssued_LeavesTheRegistrationAsItWas()
    {
        var (processor, manager, tokenService, idGenerator) = CreateProcessor(_ => { });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("rotated-jti");
        tokenService
            .Setup(s => s.IssueTokenAsync(
                TestTenant.Matched,
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ThrowsAsync(new InvalidOperationException("no signing key"));

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        await Assert.ThrowsAsync<InvalidOperationException>(() => processor.ProcessAsync(SingleIssuer.Tenant, request));

        manager.Verify(
            m => m.TryUpdateClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<RegisteredClient>(), It.IsAny<RegisteredClient>()),
            Times.Never);
    }

    private static RegisteredClient Existing() => new(new ClientInfo("client-1"), "jti-current");

    // RFC 7592 section 3: the response carries the full registered metadata, defaults included.
    [Fact]
    public async Task Update_ResponseEchoesGrantResponseTypesAndScope()
    {
        var (processor, _, _, idGenerator) = CreateProcessor(_ => { });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            GrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            ResponseTypes = [[ResponseTypes.Code]],
            Scope = [Scopes.OpenId, Scopes.Profile],
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), Existing(), model);

        var result = await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal(model.GrantTypes, response.GrantTypes);
        Assert.Equal(model.ResponseTypes, response.ResponseTypes);
        Assert.Equal(model.Scope, response.Scope);
    }
}
