// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Formatters;
using System.Linq;
using Abblix.Jwt;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

// The profile has to reach a client no configuration check sees: one registered while no profile was in force,
// which lives in a store nobody re-reads when the deployment turns a profile on
public class SecurityProfileClientAuthenticatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    private const string ClientId = "stored-client";

    private static TenantDefinition TenantAt(ClientSecurityProfile defaultProfile)
        => new TestIssuer { DefaultSecurityProfile = defaultProfile }.ToTenant();

    private static (SecurityProfileClientAuthenticator Authenticator, Mock<IClientAuthenticator> Inner)
        CreateAuthenticator()
        => CreateAuthenticator(NullLogger<SecurityProfileClientAuthenticator>.Instance);

    // PS256 service tokens are admitted by every profile, so a refusal comes from the client alone
    private static (SecurityProfileClientAuthenticator Authenticator, Mock<IClientAuthenticator> Inner)
        CreateAuthenticator(ILogger<SecurityProfileClientAuthenticator> logger)
        => CreateAuthenticator(logger, SigningAlgorithms.PS256, []);

    private static (SecurityProfileClientAuthenticator Authenticator, Mock<IClientAuthenticator> Inner)
        CreateAuthenticator(
            ILogger<SecurityProfileClientAuthenticator> logger,
            string serviceTokenAlgorithm,
            JsonWebKey[] encryptionKeys)
    {
        var inner = new Mock<IClientAuthenticator>();
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = serviceTokenAlgorithm;
        options.ServiceTokens.RefreshToken.Signing.Algorithm = serviceTokenAlgorithm;
        var keys = new Mock<IClientKeysProvider>();
        keys.Setup(k => k.GetEncryptionKeys(It.IsAny<ClientInfo>())).Returns(encryptionKeys.ToAsyncEnumerable());
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        creator
            .Setup(c => c.EncryptedResponseAlgorithmsSupported)
            .Returns([EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.KeyManagement.RsaOaep256]);
        var authenticator = new SecurityProfileClientAuthenticator(
            inner.Object,
            logger,
            new ClientEncryptionKeyResolver(new ProfiledJwtIssuer(creator.Object, TestEncryptionAlgorithms.Every), keys.Object, TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
            Options.Create(options));

        return (authenticator, inner);
    }

    // FAPI 2.0 section 5.4.1 covers the tokens a client is issued, so under FAPI 2.0 a client at a tenant held to none
    // does not authenticate while the deployment signs them RS256
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false)]
    [InlineData(SigningAlgorithms.PS256, true)]
    public async Task TheServiceTokensAClientWouldBeIssued_AreJudgedByItsProfile(string algorithm, bool authenticated)
    {
        var (authenticator, inner) = CreateAuthenticator(
            NullLogger<SecurityProfileClientAuthenticator>.Instance, algorithm, []);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            SecurityProfile = ClientSecurityProfile.Fapi2,
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients);

        Assert.Equal(authenticated, result.TryGetSuccess(out _));
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5, so a client with only such keys has nothing to be encrypted to
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, false, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, true, true)]
    [InlineData(null, false, true)]
    public async Task ARegisteredAlgorithmWithNoKeyToEncryptTo_DoesNotAuthenticate(
        string? registered, bool withOaep, bool authenticated)
    {
        JsonWebKey[] keys = withOaep
            ?
            [
                new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 },
                new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 },
            ]
            : [new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 }];
        var (authenticator, inner) = CreateAuthenticator(
            NullLogger<SecurityProfileClientAuthenticator>.Instance, SigningAlgorithms.PS256, keys);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            TlsClientCertificateBoundAccessTokens = true,
            IdentityTokenEncryptedResponseAlgorithm = registered,
        });

        var result = await authenticator.TryAuthenticateClientAsync(
            TenantAt(ClientSecurityProfile.Fapi1Advanced), new ClientRequest(), Clients);

        Assert.Equal(authenticated, result.TryGetSuccess(out _));
    }

    // The only place a client from a host-written store is named; otherwise the operator sees only unexplained refusals
    [Fact]
    public async Task StoredClientWithAnUndefinedProfile_ShouldBeNamedInTheLog()
    {
        var logger = new CapturingLogger();

        var (authenticator, inner) = CreateAuthenticator(logger);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            SecurityProfile = (ClientSecurityProfile)7,
        });

        await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients);

        // Selected by EVENT, not by level: this class emits a second warning of its own, and a
        // fixture that also tripped it would satisfy both assertions off the wrong line.
        var entry = Assert.Single(
            logger.Entries,
            e => e.EventId == LogEvents.ClientAuth.SecurityProfileClientAuthenticator
                .ProfileIsNotOneThisServerDefines);

        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("7", entry.Message);
        Assert.Contains(ClientId, entry.Message);
    }

    [Fact]
    public async Task TheRefusal_NamesTheClientsChoiceAndTheDeploymentsFloor()
    {
        var logger = new CapturingLogger();

        var (authenticator, inner) = CreateAuthenticator(logger);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            SecurityProfile = ClientSecurityProfile.None,
        });

        await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        var entry = Assert.Single(
            logger.Entries,
            e => e.EventId == LogEvents.ClientAuth.SecurityProfileClientAuthenticator
                .RegistrationCannotSatisfyProfile);

        Assert.Contains($"it names {ClientSecurityProfile.None}", entry.Message);
        Assert.Contains($"every client to {ClientSecurityProfile.Fapi2}", entry.Message);
    }

    [Fact]
    public async Task TheRefusal_ReadsAsASentenceWhenTheClientNamesNoProfile()
    {
        var logger = new CapturingLogger();

        var (authenticator, inner) = CreateAuthenticator(logger);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        });

        await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        var entry = Assert.Single(
            logger.Entries,
            e => e.EventId == LogEvents.ClientAuth.SecurityProfileClientAuthenticator
                .RegistrationCannotSatisfyDeploymentProfile);

        Assert.Contains("it names no profile of its own", entry.Message);
        Assert.Contains($"every client to {ClientSecurityProfile.Fapi2}", entry.Message);
    }

    [Fact]
    public async Task TheRefusal_CarriesTheClientsProfileAsAValue()
    {
        var logger = new CapturingLogger();

        var (authenticator, inner) = CreateAuthenticator(logger);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            SecurityProfile = ClientSecurityProfile.None,
        });

        await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        var entry = Assert.Single(
            logger.Entries,
            e => e.EventId == LogEvents.ClientAuth.SecurityProfileClientAuthenticator
                .RegistrationCannotSatisfyProfile);

        Assert.Equal(
            ClientSecurityProfile.None,
            Assert.IsType<ClientSecurityProfile>(
                Assert.Single(entry.Fields, f => f.Key == "ClientProfile").Value));
    }

    [Fact]
    public async Task TheRefusal_ForAClientNamingNothing_CarriesNoProfileFieldAndItsOwnEventId()
    {
        var logger = new CapturingLogger();

        var (authenticator, inner) = CreateAuthenticator(logger);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        });

        await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        var entry = Assert.Single(
            logger.Entries,
            e => e.EventId == LogEvents.ClientAuth.SecurityProfileClientAuthenticator
                .RegistrationCannotSatisfyDeploymentProfile);

        Assert.DoesNotContain(entry.Fields, f => f.Key == "ClientProfile");
        Assert.Equal(
            ClientSecurityProfile.Fapi2,
            Assert.IsType<ClientSecurityProfile>(
                Assert.Single(entry.Fields, f => f.Key == "DeploymentProfile").Value));
    }

    [Fact]
    public async Task StoredClientWithADefinedProfile_ShouldNotBeNamedInTheLog()
    {
        var logger = new CapturingLogger();

        var (authenticator, inner) = CreateAuthenticator(logger);
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            SecurityProfile = ClientSecurityProfile.Fapi2,
        });

        await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients);

        Assert.DoesNotContain(
            logger.Entries,
            e => e.EventId == LogEvents.ClientAuth.SecurityProfileClientAuthenticator
                .ProfileIsNotOneThisServerDefines);
    }

    // FAPI 2.0 section 5.3.2.1 accepts the issuer identifier alone, however the client's exception was stored
    [Theory]
    [InlineData(ClientSecurityProfile.None, true)]
    [InlineData(ClientSecurityProfile.Fapi2, false)]
    public async Task TokenEndpointAudienceException_IsRefusedUnderFapi2(ClientSecurityProfile profile, bool accepted)
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint,
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(profile), new ClientRequest(), Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    private static void Authenticates(Mock<IClientAuthenticator> inner, ClientInfo clientInfo)
        => inner.Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.None)]
    public async Task StoredClientCannotSatisfyProfile_ShouldReturnNull(string method)
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId) { TokenEndpointAuthMethod = method });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        Assert.False(result.TryGetSuccess(out _));

        // A public client presented no credential, so it is refused as one that presented none (RFC 9701 section 5
        // answers that 400 at introspection), and a client whose shared secret verified as one whose credential failed
        Assert.Equal(method == ClientAuthenticationMethods.None, result.GetFailure() is UnauthenticatedCallerError);
    }

    [Fact]
    public async Task StoredClientAllowsAForbiddenResponseType_ShouldReturnNull()
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            // The code type is allowed too, so only the forbidden-type clause refuses: a hybrid pair alone would
            // also trip the clause requiring the code type
            AllowedResponseTypes = [[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.IdToken]],
            // At the RS256 defaults the FAPI 2.0 signing clause would refuse the client as well, and the row would
            // stay green with the response-type clause deleted
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    // FAPI 2.0 section 5.3.2.2 binds the response type only for the authorization endpoint; a client registering none
    // is issued no ID token or authorization response, so their RS256 defaults do not count, unlike CIBA's
    [Theory]
    [InlineData(null, true)]
    [InlineData(GrantTypes.Ciba, false)]
    public async Task StoredClientRegisteringNoResponseType_Authenticates(string? grantType, bool authenticated)
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedGrantTypes = grantType is null ? [] : [grantType],
            AllowedResponseTypes = [],
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        Assert.Equal(authenticated, result.TryGetSuccess(out _));
    }

    // A host-written store can hand back a value the enum does not define; it resolves to the strictest bundle
    [Fact]
    public async Task StoredClientCarriesAProfileThisServerDoesNotDefine_ShouldReturnNull()
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            SecurityProfile = (ClientSecurityProfile)7,
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task StoredClientWithAnUndefinedProfileButCompliant_ShouldAuthenticate()
    {
        var (authenticator, inner) = CreateAuthenticator();
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            SecurityProfile = (ClientSecurityProfile)7,
            // The strictest bundle admits only the FAPI signature algorithms for what the server signs for the client
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            TlsClientCertificateBoundAccessTokens = true,
        };
        Authenticates(inner, clientInfo);

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients);

        Assert.Same(clientInfo, result.GetSuccess());
    }

    [Fact]
    public async Task StoredClientSatisfiesProfile_ShouldAuthenticate()
    {
        var (authenticator, inner) = CreateAuthenticator();
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            // FAPI 2.0 section 5.4.1 admits no RS256 in what the server signs for the client
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };
        Authenticates(inner, clientInfo);

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        Assert.Same(clientInfo, result.GetSuccess());
    }

    // FAPI 2.0 section 5.3.2.1 rejects the resource owner password credentials grant
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task StoredClientConfiguredForThePasswordGrant_DoesNotAuthenticateUnderFapi2(
        bool password, bool authenticated)
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedGrantTypes = password
                ? [GrantTypes.AuthorizationCode, GrantTypes.Password]
                : [GrantTypes.AuthorizationCode],
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients);

        Assert.Equal(authenticated, result.TryGetSuccess(out _));
    }

    // The FAPI CIBA profile section 5.2.2 has the server not support the CIBA push mode
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, null, BackchannelTokenDeliveryModes.Push, false)]
    [InlineData(ClientSecurityProfile.Fapi2, null, BackchannelTokenDeliveryModes.Ping, true)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null, BackchannelTokenDeliveryModes.Push, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null, BackchannelTokenDeliveryModes.Ping, true)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Push, false)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Ping, true)]
    public async Task StoredClientInThePushMode_DoesNotAuthenticateUnderFapi(
        ClientSecurityProfile profile, ClientSecurityProfile? clientProfile, string deliveryMode, bool authenticated)
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            SecurityProfile = clientProfile,
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            AllowedGrantTypes = [GrantTypes.Ciba],
            AllowedResponseTypes = [],
            BackChannelTokenDeliveryMode = deliveryMode,
            BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba"),
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        });

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(profile), new ClientRequest(), Clients);

        Assert.Equal(authenticated, result.TryGetSuccess(out _));
    }

    // FAPI 1.0 Part 2 section 8.2 sender-constrains access tokens by mutual TLS only, so DPoP does not serve
    [Theory]
    [InlineData(true, true, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, true)]
    public async Task UnderFapi1Advanced_AClientNoCertificateBoundTokenServes_DoesNotAuthenticate(
        bool requireDPoP, bool certificateBound, bool authenticated)
    {
        var (authenticator, inner) = CreateAuthenticator();
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            RequireDPoP = requireDPoP,
            TlsClientCertificateBoundAccessTokens = certificateBound,
        };
        Authenticates(inner, clientInfo);

        var result = await authenticator.TryAuthenticateClientAsync(
            TenantAt(ClientSecurityProfile.Fapi1Advanced), new ClientRequest(), Clients);

        Assert.Equal(authenticated, result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task NoProfile_ShouldAuthenticateWhateverTheRegistration()
    {
        var (authenticator, inner) = CreateAuthenticator();
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        };
        Authenticates(inner, clientInfo);

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients);

        Assert.Same(clientInfo, result.GetSuccess());
    }

    [Fact]
    public async Task TheClientProfileAddsToTheDefaultRatherThanReplacingIt()
    {
        var (underFloor, underFloorInner) = CreateAuthenticator();
        Authenticates(underFloorInner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            SecurityProfile = ClientSecurityProfile.None,
        });

        Assert.False((await underFloor.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients)).TryGetSuccess(out _));

        var (tightened, tightenedInner) = CreateAuthenticator();
        Authenticates(tightenedInner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            SecurityProfile = ClientSecurityProfile.Fapi2,
        });

        Assert.False((await tightened.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients)).TryGetSuccess(out _));
    }

    [Fact]
    public async Task NoProfileEitherSide_LeavesASharedSecretClientAlone()
    {
        var (unprofiled, unprofiledInner) = CreateAuthenticator();
        Authenticates(unprofiledInner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            SecurityProfile = ClientSecurityProfile.None,
        });

        Assert.True((await unprofiled.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest(), Clients)).TryGetSuccess(out _));
    }

    [Fact]
    public async Task InnerRefuses_ShouldReturnNull()
    {
        var (authenticator, inner) = CreateAuthenticator();
        inner.Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        Assert.False((await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.Fapi2), new ClientRequest(), Clients)).TryGetSuccess(out _));
    }

    // Hand-written: a mock proxy cannot be built over ILogger closed on the internal type under test. Its ?? [] would
    // satisfy an absent-field assertion, so such a test also asserts a field that is present
    private sealed class CapturingLogger : ILogger<SecurityProfileClientAuthenticator>
    {
        public List<(LogLevel Level, int EventId, string Message, IReadOnlyList<KeyValuePair<string, object?>> Fields)>
            Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Entries.Add((
                logLevel,
                eventId.Id,
                formatter(state, exception),
                state as IReadOnlyList<KeyValuePair<string, object?>> ?? []));
    }

    // FAPI 1.0 Part 2 section 8.6 forbids RS256, so a client left at the RS256 default is refused at authentication
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false)]
    [InlineData(SigningAlgorithms.PS256, true)]
    public async Task StoredClientSignedForOutsideTheFapiAlgorithms_ShouldReturnNull(string algorithm, bool accepted)
    {
        var (authenticator, inner) = CreateAuthenticator();
        Authenticates(inner, new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdentityTokenSignedResponseAlgorithm = algorithm,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            TlsClientCertificateBoundAccessTokens = true,
        });

        var result = await authenticator.TryAuthenticateClientAsync(
            TenantAt(ClientSecurityProfile.Fapi1Advanced), new ClientRequest(), Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    private static ClientInfo Registering(ClientInfo client, string setting, string algorithm) => setting switch
    {
        nameof(ClientInfo.IdentityTokenEncryptedResponseAlgorithm) => client with { IdentityTokenEncryptedResponseAlgorithm = algorithm },
        nameof(ClientInfo.UserInfoEncryptedResponseAlgorithm) => client with { UserInfoEncryptedResponseAlgorithm = algorithm },
        nameof(ClientInfo.IntrospectionEncryptedResponseAlgorithm) => client with { IntrospectionEncryptedResponseAlgorithm = algorithm },
        nameof(ClientInfo.AuthorizationEncryptedResponseAlgorithm) => client with { AuthorizationEncryptedResponseAlgorithm = algorithm },
        _ => throw new ArgumentOutOfRangeException(nameof(setting), setting, null),
    };

    [Theory]
    [InlineData(nameof(ClientInfo.IdentityTokenEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.IdentityTokenEncryptedResponseAlgorithm), true)]
    [InlineData(nameof(ClientInfo.UserInfoEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.UserInfoEncryptedResponseAlgorithm), true)]
    [InlineData(nameof(ClientInfo.IntrospectionEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.IntrospectionEncryptedResponseAlgorithm), true)]
    [InlineData(nameof(ClientInfo.AuthorizationEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.AuthorizationEncryptedResponseAlgorithm), true)]
    public async Task EachRegisteredEncryption_IsJudged(string setting, bool withKey)
    {
        JsonWebKey[] keys = withKey
            ?
            [
                new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 },
                new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 },
            ]
            : [new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 }];
        var (authenticator, inner) = CreateAuthenticator(
            NullLogger<SecurityProfileClientAuthenticator>.Instance, SigningAlgorithms.PS256, keys);
        Authenticates(inner, Registering(
            new ClientInfo(ClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
                AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
                UserInfoSignedResponseAlgorithm = SigningAlgorithms.PS256,
                TlsClientCertificateBoundAccessTokens = true,
            },
            setting,
            EncryptionAlgorithms.KeyManagement.RsaOaep256));

        var result = await authenticator.TryAuthenticateClientAsync(
            TenantAt(ClientSecurityProfile.Fapi1Advanced), new ClientRequest(), Clients);

        Assert.Equal(withKey, result.TryGetSuccess(out _));
    }
}
