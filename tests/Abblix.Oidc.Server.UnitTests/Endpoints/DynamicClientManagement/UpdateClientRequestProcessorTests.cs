// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

/// <summary>
/// Verifies RFC 7592 client-update behavior: the update (a full replacement) re-persists the
/// per-client scope set, and it rotates the registration access token's jti so previously issued
/// tokens are invalidated (RFC 7592 section 5).
/// </summary>
public class UpdateClientRequestProcessorTests
{
    private static (UpdateClientRequestProcessor processor, Mock<IClientInfoManager> manager,
        Mock<IRegistrationAccessTokenService> tokenService, Mock<IRegistrationAccessTokenStore> tokenStore,
        Mock<ITokenIdGenerator> idGenerator)
        CreateProcessor(Action<ClientInfo> onSave)
    {
        var clientInfoManager = new Mock<IClientInfoManager>(MockBehavior.Strict);
        clientInfoManager
            .Setup(m => m.UpdateClientAsync(It.IsAny<ClientInfo>()))
            .Callback(onSave)
            .Returns(Task.CompletedTask);

        var tokenService = new Mock<IRegistrationAccessTokenService>(MockBehavior.Loose);
        tokenService
            .Setup(s => s.IssueTokenAsync(
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ReturnsAsync("registration-access-token");

        var tokenStore = new Mock<IRegistrationAccessTokenStore>(MockBehavior.Loose);
        var idGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);

        var processor = new UpdateClientRequestProcessor(
            clientInfoManager.Object, tokenService.Object, tokenStore.Object, idGenerator.Object, TimeProvider.System);

        return (processor, clientInfoManager, tokenService, tokenStore, idGenerator);
    }

    // The trust a client was registered with is no registration metadata, so an update keeps it.
    [Theory]
    [InlineData(ClientTrust.Trusted)]
    [InlineData(ClientTrust.Untrusted)]
    public async Task AnUpdate_KeepsTheTrustTheClientWasRegisteredWith(ClientTrust trust)
    {
        ClientInfo? saved = null;
        var (processor, _, _, _, idGenerator) = CreateProcessor(c => saved = c);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var model = new ClientRegistrationRequest { RedirectUris = [new Uri("https://client.example.com/cb")] };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), new ClientInfo("client-1") { Trust = trust }, model);

        await processor.ProcessAsync(request);

        Assert.Equal(trust, saved!.Trust);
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
        var (processor, _, _, _, idGenerator) = CreateProcessor(c => saved = c);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var stored = new ClientInfo("client-1")
        {
            TokenEndpointAuthMethod = storedMethod,
            PlainPkceAllowed = true,
            AllowCrossClientSubjectTokenExchange = true,
        };
        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            TokenEndpointAuthMethod = updatedMethod,
        };

        await processor.ProcessAsync(new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), stored, model));

        Assert.Equal(kept, saved!.PlainPkceAllowed);
        Assert.Equal(kept, saved.AllowCrossClientSubjectTokenExchange);
    }

    /// <summary>
    /// RFC 7592 section 2.2 replaces the client metadata; what the host set and no metadata carries, the security
    /// profile among it, stays with the client.
    /// </summary>
    [Fact]
    public async Task AnUpdate_KeepsWhatTheHostSetOnTheClient()
    {
        ClientInfo? saved = null;
        var (processor, _, _, _, idGenerator) = CreateProcessor(c => saved = c);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");
        var hostSet = new ClientInfo("client-1")
        {
            SecurityProfile = ClientSecurityProfile.Fapi2,
            PlainPkceAllowed = true,
            AuthorizationCodeExpiresIn = TimeSpan.FromSeconds(17),
            AccessTokenExpiresIn = TimeSpan.FromSeconds(19),
            RefreshToken = new() { AbsoluteExpiresIn = TimeSpan.FromHours(2), SlidingExpiresIn = null },
            IdentityTokenExpiresIn = TimeSpan.FromSeconds(23),
            AllowedResponseModes = [ResponseModes.FormPost],
            LogoutTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            ForceUserClaimsInIdentityToken = true,
            ForceAuthorizationDetailsInIdentityToken = true,
            ResourceLocations = [new Uri("https://payments.example.com/")],
            AllowCrossClientSubjectTokenExchange = true,
            AllowCrossClientIntrospection = true,
            ParseLoginHintTokenAsJwt = false,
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
        var request = new ValidUpdateClientRequest(new UpdateClientRequest(new ClientRequest(), model), hostSet, model);

        await processor.ProcessAsync(request);

        Assert.NotNull(saved);
        Assert.Equal(hostSet.SecurityProfile, saved.SecurityProfile);
        Assert.Equal(hostSet.PlainPkceAllowed, saved.PlainPkceAllowed);
        Assert.Equal(hostSet.AuthorizationCodeExpiresIn, saved.AuthorizationCodeExpiresIn);
        Assert.Equal(hostSet.AccessTokenExpiresIn, saved.AccessTokenExpiresIn);
        Assert.Equal(hostSet.RefreshToken, saved.RefreshToken);
        Assert.Equal(hostSet.IdentityTokenExpiresIn, saved.IdentityTokenExpiresIn);
        Assert.Equal(hostSet.AllowedResponseModes, saved.AllowedResponseModes);
        Assert.Equal(hostSet.LogoutTokenSignedResponseAlgorithm, saved.LogoutTokenSignedResponseAlgorithm);
        Assert.Equal(hostSet.ForceUserClaimsInIdentityToken, saved.ForceUserClaimsInIdentityToken);
        Assert.Equal(
            hostSet.ForceAuthorizationDetailsInIdentityToken, saved.ForceAuthorizationDetailsInIdentityToken);
        Assert.Equal(hostSet.ResourceLocations, saved.ResourceLocations);
        Assert.Equal(hostSet.AllowCrossClientSubjectTokenExchange, saved.AllowCrossClientSubjectTokenExchange);
        Assert.Equal(hostSet.AllowCrossClientIntrospection, saved.AllowCrossClientIntrospection);
        Assert.Equal(hostSet.ParseLoginHintTokenAsJwt, saved.ParseLoginHintTokenAsJwt);
        Assert.Equal(hostSet.ExpiresAfter, saved.ExpiresAfter);
        Assert.Equal(hostSet.BackChannelLogout.LogoutTokenExpiresIn, saved.BackChannelLogout?.LogoutTokenExpiresIn);
    }

    [Fact]
    public async Task Update_PreservesAllowedScopes()
    {
        // Arrange
        ClientInfo? saved = null;
        var (processor, _, _, _, idGenerator) = CreateProcessor(c => saved = c);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            Scope = [Scopes.OpenId, Scopes.Profile],
        };
        var existing = new ClientInfo("client-1");
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), existing, model);

        // Act
        await processor.ProcessAsync(request);

        // Assert
        Assert.NotNull(saved);
        Assert.Equal(model.Scope, saved.AllowedScopes);
    }

    /// <summary>
    /// #27 regression: the update (a full replacement) must map the signed/encrypted response algorithms
    /// the register path maps, otherwise a resubmitted metadata set is silently reset to ClientInfo defaults
    /// (id_token → RS256, userinfo/introspection → none). A client registered with a non-default signing
    /// algorithm would have its subsequent ID tokens fail signature validation after any update (RFC 7592 section 2.2).
    /// </summary>
    [Fact]
    public async Task Update_PreservesSignedAndIntrospectionResponseAlgorithms()
    {
        // Arrange
        ClientInfo? saved = null;
        var (processor, _, _, _, idGenerator) = CreateProcessor(c => saved = c);
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            IdTokenSignedResponseAlg = SigningAlgorithms.PS256,       // non-default (default RS256)
            UserInfoSignedResponseAlg = SigningAlgorithms.RS256,      // non-default (default none)
            IntrospectionSignedResponseAlg = SigningAlgorithms.RS256, // non-default (default none)
            IntrospectionEncryptedResponseAlg = "RSA-OAEP",
            IntrospectionEncryptedResponseEnc = "A128CBC-HS256",
        };
        var existing = new ClientInfo("client-1");
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), existing, model);

        // Act
        await processor.ProcessAsync(request);

        // Assert
        Assert.NotNull(saved);
        Assert.Equal(SigningAlgorithms.PS256, saved.IdentityTokenSignedResponseAlgorithm);
        Assert.Equal(SigningAlgorithms.RS256, saved.UserInfoSignedResponseAlgorithm);
        Assert.Equal(SigningAlgorithms.RS256, saved.IntrospectionSignedResponseAlgorithm);
        Assert.Equal("RSA-OAEP", saved.IntrospectionEncryptedResponseAlgorithm);
        Assert.Equal("A128CBC-HS256", saved.IntrospectionEncryptedResponseEncryption);
    }

    /// <summary>
    /// Verifies the update rotates the registration access token jti: a freshly generated id is
    /// recorded in the binding store and embedded in the issued token. Because the validator binds
    /// the token to the stored jti, this invalidates every token issued before the update (RFC 7592 section 5).
    /// </summary>
    [Fact]
    public async Task Update_RotatesRegistrationAccessTokenId()
    {
        // Arrange
        var (processor, _, tokenService, tokenStore, idGenerator) = CreateProcessor(_ => { });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("rotated-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };
        var existing = new ClientInfo("client-1");
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), existing, model);

        // Act
        await processor.ProcessAsync(request);

        // Assert
        tokenStore.Verify(s => s.SetTokenIdAsync("client-1", "rotated-jti"), Times.Once);
        tokenService.Verify(
            s => s.IssueTokenAsync("client-1", It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), "rotated-jti"),
            Times.Once);
    }

    /// <summary>
    /// A token that cannot be issued must not rotate away the one the client holds.
    /// </summary>
    [Fact]
    public async Task Update_WhoseTokenCannotBeIssued_LeavesTheRegistrationAsItWas()
    {
        var (processor, manager, tokenService, tokenStore, idGenerator) = CreateProcessor(_ => { });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("rotated-jti");
        tokenService
            .Setup(s => s.IssueTokenAsync(
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan?>(), It.IsAny<string>()))
            .ThrowsAsync(new InvalidOperationException("no signing key"));

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), new ClientInfo("client-1"), model);

        await Assert.ThrowsAsync<InvalidOperationException>(() => processor.ProcessAsync(request));

        manager.Verify(m => m.UpdateClientAsync(It.IsAny<ClientInfo>()), Times.Never);
        tokenStore.Verify(s => s.SetTokenIdAsync(It.IsAny<string>(), It.IsAny<string>()), Times.Never);
    }

    /// <summary>
    /// Verifies the update response carries grant_types, response_types and scope per RFC 7592 section 3:
    /// the response must contain the full registered metadata (including DTO defaults), otherwise
    /// the client cannot confirm the result of the full-replacement update.
    /// </summary>
    [Fact]
    public async Task Update_ResponseEchoesGrantResponseTypesAndScope()
    {
        // Arrange
        var (processor, _, _, _, idGenerator) = CreateProcessor(_ => { });
        idGenerator.Setup(g => g.GenerateTokenId()).Returns("new-jti");

        var model = new ClientRegistrationRequest
        {
            RedirectUris = [new Uri("https://client.example.com/cb")],
            GrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            ResponseTypes = [[ResponseTypes.Code]],
            Scope = [Scopes.OpenId, Scopes.Profile],
        };
        var existing = new ClientInfo("client-1");
        var request = new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), model), existing, model);

        // Act
        var result = await processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal(model.GrantTypes, response.GrantTypes);
        Assert.Equal(model.ResponseTypes, response.ResponseTypes);
        Assert.Equal(model.Scope, response.Scope);
    }
}
