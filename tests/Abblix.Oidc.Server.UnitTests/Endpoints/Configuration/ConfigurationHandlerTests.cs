// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Jwt;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Endpoints.Configuration;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ReusePrevention;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Utils;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Abblix.Tests.Shared;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Configuration;

public class ConfigurationHandlerTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    [Fact]
    public async Task TheDocument_ListsTheScopesClaimsAndSubjectTypesOfTheTenantItIsBuiltFor()
    {
        var scopeClaims = new Mock<IScopeClaimsProvider>();
        scopeClaims.Setup(p => p.ScopesSupported(TestTenant.Matched)).Returns([Scopes.OpenId, "orders"]);
        scopeClaims.Setup(p => p.ClaimsSupported(TestTenant.Matched)).Returns(["sub", "order_id"]);
        var scopesAndClaims = new Mock<IScopesAndClaimsProvider>();
        scopesAndClaims.Setup(p => p.SubjectTypesSupported(TestTenant.Matched)).Returns(["public", "pairwise"]);
        var acr = new Mock<IAcrMetadataProvider>();
        acr.Setup(p => p.AcrValuesSupported(TestTenant.Matched)).Returns(["urn:example:acr:strong"]);

        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions());
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported).Returns([]);

        var handler = new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            Mock.Of<IAuthorizationMetadataProvider>(),
            scopeClaims.Object,
            scopesAndClaims.Object,
            Mock.Of<IJwtAlgorithmsProvider>(),
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            [],
            acr.Object,
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);

        var document = await handler.HandleAsync(SingleIssuer.Tenant);

        Assert.Equal(SingleIssuer.Tenant.Issuer, document.Issuer);
        Assert.Equal([Scopes.OpenId, "orders"], document.ScopesSupported);
        Assert.Equal(["sub", "order_id"], document.ClaimsSupported);
        Assert.Equal(["public", "pairwise"], document.SubjectTypesSupported);
        Assert.Equal(["urn:example:acr:strong"], document.AcrValuesSupported);
    }

    // FAPI 1.0 Part 2 sections 8.6 and 8.6.1: Advanced allows only PS256 and ES256 signing and no RSA1_5 key
    // management, while userinfo and introspection responses may still be plain JSON.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, true)]
    [InlineData(ClientSecurityProfile.None, false)]
    public async Task TheDocument_AdvertisesWhatTheTenantsProfileAdmits(ClientSecurityProfile profile, bool narrowed)
    {
        string[] signing = [SigningAlgorithms.RS256, SigningAlgorithms.PS256, SigningAlgorithms.ES256];
        string[] keyManagement = [EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.KeyManagement.RsaOaep256];
        var algorithms = new Mock<IJwtAlgorithmsProvider>();
        algorithms.Setup(a => a.SignedResponseAlgorithmsSupported).Returns([SigningAlgorithms.None, ..signing]);
        algorithms.Setup(a => a.SigningAlgorithmsSupported).Returns(signing);
        algorithms.Setup(a => a.TokenEndpointAuthSigningAlgValuesSupported).Returns(signing);
        algorithms.Setup(a => a.DpopSigningAlgorithmsSupported).Returns(signing);
        algorithms.Setup(a => a.AuthorizationSigningAlgValuesSupported).Returns(signing);
        algorithms.Setup(a => a.IntrospectionSigningAlgValuesSupported).Returns(signing);
        algorithms.Setup(a => a.RequestObjectEncryptionAlgValuesSupported).Returns(keyManagement);
        algorithms.Setup(a => a.AuthorizationEncryptionAlgValuesSupported).Returns(keyManagement);
        algorithms.Setup(a => a.IntrospectionEncryptionAlgValuesSupported).Returns(keyManagement);
        var metadata = new Mock<IAuthorizationMetadataProvider>();
        metadata.Setup(m => m.RequestParameterSupported).Returns(true);
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions());
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.PrivateKeyJwt]);
        // A key declaring no algorithm, whose material performs every RSA key management algorithm
        var keys = KeysProviderOf(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption));
        var handler = new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            metadata.Object,
            Mock.Of<IScopeClaimsProvider>(),
            Mock.Of<IScopesAndClaimsProvider>(),
            algorithms.Object,
            keys,
            [],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);

        var document = await handler.HandleAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant());

        string[] admitted = narrowed ? [SigningAlgorithms.PS256, SigningAlgorithms.ES256] : signing;
        string[] encryption = narrowed ? [EncryptionAlgorithms.KeyManagement.RsaOaep256] : keyManagement;
        // An unsigned ID token is one no profile admits
        Assert.Equal(narrowed ? admitted : [SigningAlgorithms.None, ..signing], document.IdTokenSigningAlgValuesSupported);
        Assert.Equal(admitted, document.RequestObjectSigningAlgValuesSupported);
        Assert.Equal(admitted, document.TokenEndpointAuthSigningAlgValuesSupported);
        // RFC 9449 section 5.1: dpop_signing_alg_values_supported signals "support for DPoP in general", which FAPI
        // 1.0 Advanced refuses (Part 2 section 8.2), so the document carries none
        Assert.Equal(narrowed ? null : signing, document.DpopSigningAlgValuesSupported);
        Assert.Equal(admitted, document.AuthorizationSigningAlgValuesSupported);
        Assert.Equal([SigningAlgorithms.None, ..admitted], document.UserInfoSigningAlgValuesSupported);
        Assert.Equal(encryption, document.RequestObjectEncryptionAlgValuesSupported);
        Assert.Equal(encryption, document.AuthorizationEncryptionAlgValuesSupported);
        Assert.Equal(encryption, document.IntrospectionEncryptionAlgValuesSupported);
    }

    // Revocation and introspection authenticate like the token endpoint, and RFC 8414 section 2 requires the
    // assertion algorithms beside their methods once a JWT-based method is listed.
    [Theory]
    [InlineData(OidcEndpoints.Revocation | OidcEndpoints.Introspection)]
    [InlineData(OidcEndpoints.Revocation)]
    [InlineData(OidcEndpoints.Introspection)]
    public async Task TheDocument_ListsTheMethodsTheRevocationAndIntrospectionEndpointsAccept(OidcEndpoints enabled)
    {
        string[] methods =
        [
            ClientAuthenticationMethods.None,
            ClientAuthenticationMethods.ClientSecretBasic,
            ClientAuthenticationMethods.ClientSecretPost,
            ClientAuthenticationMethods.PrivateKeyJwt,
        ];
        string[] signing = [SigningAlgorithms.RS256, SigningAlgorithms.PS256];
        var algorithms = new Mock<IJwtAlgorithmsProvider>();
        algorithms.Setup(a => a.TokenEndpointAuthSigningAlgValuesSupported).Returns(signing);
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions { EnabledEndpoints = OidcEndpoints.Base | enabled });
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported).Returns(methods);
        var handler = new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            Mock.Of<IAuthorizationMetadataProvider>(),
            Mock.Of<IScopeClaimsProvider>(),
            Mock.Of<IScopesAndClaimsProvider>(),
            algorithms.Object,
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            [],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);

        var document = await handler.HandleAsync(SingleIssuer.Tenant);

        var revocation = enabled.HasFlag(OidcEndpoints.Revocation);
        Assert.Equal(revocation ? methods : null, document.RevocationEndpointAuthMethodsSupported);
        Assert.Equal(revocation ? signing : null, document.RevocationEndpointAuthSigningAlgValuesSupported);

        // Tied to the rule the introspection endpoint refuses a caller by, so the two cannot drift apart
        var introspection = enabled.HasFlag(OidcEndpoints.Introspection);
        Assert.Equal(
            introspection ? methods.Where(IntrospectionCallers.Admit) : null,
            document.IntrospectionEndpointAuthMethodsSupported);
        Assert.Equal(introspection ? signing : null, document.IntrospectionEndpointAuthSigningAlgValuesSupported);
        Assert.DoesNotContain(ClientAuthenticationMethods.None, document.IntrospectionEndpointAuthMethodsSupported ?? []);
    }

    // In the order the authorization endpoint metadata lists them.
    private static readonly string[] EveryResponseType =
    [
        ResponseTypes.Code,
        ResponseTypes.Token,
        ResponseTypes.IdToken,
        ResponseTypes.None,
        $"{ResponseTypes.Code} {ResponseTypes.Token}",
        $"{ResponseTypes.Code} {ResponseTypes.IdToken}",
        $"{ResponseTypes.Token} {ResponseTypes.IdToken}",
        $"{ResponseTypes.Code} {ResponseTypes.Token} {ResponseTypes.IdToken}",
    ];

    // FAPI 2.0 Security Profile section 5.3.2.2 requires response_type code, and the tenant's profile binds every
    // client, so the document of a FAPI 2.0 tenant lists code alone.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, true)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests, true)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, true)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, true)]
    [InlineData(ClientSecurityProfile.None, false)]
    public async Task TheDocument_ListsTheResponseTypesTheTenantsProfileAdmits(
        ClientSecurityProfile profile,
        bool codeOnly)
    {
        var metadata = new Mock<IAuthorizationMetadataProvider>();
        metadata.Setup(m => m.ResponseTypesSupported).Returns(EveryResponseType);
        var handler = HandlerFor(Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict), metadata.Object);

        var document = await handler.HandleAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant());

        Assert.Equal(codeOnly ? [ResponseTypes.Code] : EveryResponseType, document.ResponseTypesSupported);
    }

    // FAPI 1.0 Part 2 section 5.2.2 requires response_type "code id_token", or "code" with response_mode jwt.
    [Fact]
    public async Task TheDocument_ListsTheSignedResponseTypes_WhereTheTenantsProfileRequiresASignedResponse()
    {
        var metadata = new Mock<IAuthorizationMetadataProvider>();
        metadata.Setup(m => m.ResponseTypesSupported).Returns(EveryResponseType);
        var handler = HandlerFor(Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict), metadata.Object);

        var document = await handler.HandleAsync(
            new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant());

        Assert.Equal(
            [ResponseTypes.Code, $"{ResponseTypes.Code} {ResponseTypes.IdToken}"],
            document.ResponseTypesSupported);
    }

    // The implicit grant serves front-channel tokens (RFC 7591 section 2.1), which FAPI 2.0 section 5.3.2.2
    // refuses. FAPI 1.0 Advanced admits code id_token, a hybrid response type, and so keeps it.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, false)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests, false)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, false)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, true)]
    [InlineData(ClientSecurityProfile.None, true)]
    public async Task TheDocument_ListsTheImplicitGrantType_OnlyWhereTheTenantsProfileAdmitsAnImplicitResponse(
        ClientSecurityProfile profile,
        bool implicitListed)
    {
        string[] grantTypes =
        [
            GrantTypes.AuthorizationCode,
            GrantTypes.Implicit,
            GrantTypes.RefreshToken,
            GrantTypes.ClientCredentials,
        ];
        var scopesAndClaims = new Mock<IScopesAndClaimsProvider>();
        scopesAndClaims.Setup(p => p.GrantTypesSupported).Returns(grantTypes);
        var handler = HandlerFor(
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            Mock.Of<IAuthorizationMetadataProvider>(),
            scopesAndClaims.Object);

        var document = await handler.HandleAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant());

        Assert.Equal(
            implicitListed ? grantTypes : grantTypes.Where(grantType => grantType != GrantTypes.Implicit),
            document.GrantTypesSupported);
    }

    // A response type counts as accepted where it passes with the default response mode or with jwt, which a
    // profile requiring a signed response asks for.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    public async Task TheDocument_ListsExactlyTheResponseTypesTheAuthorizationEndpointAccepts(ClientSecurityProfile profile)
    {
        IAuthorizationResponseBuilder[] builders =
        [
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Code),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Token),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.IdToken),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.None),
        ];
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();
        var validator = new FlowTypeValidator(Mock.Of<ILogger<FlowTypeValidator>>(), builders);
        var everyResponseType = EveryResponseType.Select(responseType => responseType.Split(' ')).ToArray();

        async Task<bool> AcceptedAsync(string[] responseType)
        {
            foreach (var responseMode in new[] { null, ResponseModes.Jwt })
            {
                var context = new AuthorizationValidationContext(new AuthorizationRequest
                {
                    ClientId = TestConstants.DefaultClientId,
                    ResponseType = responseType,
                    ResponseMode = responseMode,
                })
                {
                    Clients = Mock.Of<IClientInfoProvider>(),
                    ClientInfo = new ClientInfo(TestConstants.DefaultClientId) { AllowedResponseTypes = everyResponseType },
                };

                if (await validator.ValidateAsync(tenant, context) is null)
                    return true;
            }

            return false;
        }

        var accepted = new List<string>();
        foreach (var responseType in everyResponseType)
        {
            if (await AcceptedAsync(responseType))
                accepted.Add(string.Join(' ', responseType));
        }

        // The metadata the server builds accepts request objects, so the handler asks for the keys to encrypt one to
        var handler = HandlerFor(KeysProviderOf(), new AuthorizationMetadataProvider(builders));
        var document = await handler.HandleAsync(tenant);

        Assert.Equal(accepted, document.ResponseTypesSupported);
    }

    // FAPI 2.0 Security Profile section 5.3.2.1 refuses the password grant. The client uses mutual TLS and PS256
    // ID tokens, so every profile admits it but for its grant.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    public async Task TheDocument_ListsExactlyTheGrantTypesTheTokenEndpointLetsAClientUse(ClientSecurityProfile profile)
    {
        string[] grantTypes =
        [
            GrantTypes.AuthorizationCode,
            GrantTypes.RefreshToken,
            GrantTypes.ClientCredentials,
            GrantTypes.Password,
        ];
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        var accepted = new List<string>();
        foreach (var grantType in grantTypes)
        {
            var client = new ClientInfo(TestConstants.DefaultClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
                AllowedGrantTypes = [grantType],
                AllowedResponseTypes = [],
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
                AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            };
            var authenticated = await AuthenticatorOver(client).TryAuthenticateClientAsync(tenant, new ClientRequest(), Clients);
            if (authenticated.TryGetSuccess(out _))
                accepted.Add(grantType);
        }

        var scopesAndClaims = new Mock<IScopesAndClaimsProvider>();
        scopesAndClaims.Setup(p => p.GrantTypesSupported).Returns(grantTypes);
        var handler = HandlerFor(
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            Mock.Of<IAuthorizationMetadataProvider>(),
            scopesAndClaims.Object);

        var document = await handler.HandleAsync(tenant);

        Assert.Equal(accepted, document.GrantTypesSupported);
    }

    // FAPI 2.0 section 5.3.2.1 and FAPI 1.0 Part 2 section 5.2.2 require sender-constrained tokens, and FAPI CIBA
    // section 5.2.2 bars push mode. CIBA Core 1.0 section 4 lets a server list only some modes.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    public async Task TheDocument_ListsExactlyTheTokenDeliveryModesAClientCanAuthenticateIn(ClientSecurityProfile profile)
    {
        string[] deliveryModes =
        [
            BackchannelTokenDeliveryModes.Poll,
            BackchannelTokenDeliveryModes.Ping,
            BackchannelTokenDeliveryModes.Push,
        ];
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        var accepted = new List<string>();
        foreach (var deliveryMode in deliveryModes)
        {
            var client = new ClientInfo(TestConstants.DefaultClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
                AllowedGrantTypes = [GrantTypes.Ciba],
                AllowedResponseTypes = [],
                BackChannelTokenDeliveryMode = deliveryMode,
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
                AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            };
            var authenticated = await AuthenticatorOver(client).TryAuthenticateClientAsync(tenant, new ClientRequest(), Clients);
            if (authenticated.TryGetSuccess(out _))
                accepted.Add(deliveryMode);
        }

        var ciba = new Mock<IAuthenticationCompletionHandler>();
        ciba.Setup(c => c.TokenDeliveryModesSupported).Returns(deliveryModes);
        var handler = HandlerFor(
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            Mock.Of<IAuthorizationMetadataProvider>(),
            cibaCompletionHandler: ciba.Object);

        var document = await handler.HandleAsync(tenant);

        Assert.Equal(accepted, document.BackChannelTokenDeliveryModesSupported);
    }

    // FAPI 2.0 section 5.3.2.1 and FAPI 1.0 Part 2 section 5.2.2 admit only mutual TLS and private_key_jwt. The
    // client is otherwise admissible, so its method alone decides, and an undefined profile gets every control.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    [InlineData((ClientSecurityProfile)int.MaxValue)]
    public async Task TheDocument_ListsExactlyTheMethodsAClientCanAuthenticateWith(ClientSecurityProfile profile)
    {
        string[] methods =
        [
            ClientAuthenticationMethods.None,
            ClientAuthenticationMethods.ClientSecretBasic,
            ClientAuthenticationMethods.ClientSecretPost,
            ClientAuthenticationMethods.ClientSecretJwt,
            ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAuthenticationMethods.TlsClientAuth,
            ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        ];
        string[] signing = [SigningAlgorithms.HS256, SigningAlgorithms.RS256, SigningAlgorithms.PS256, SigningAlgorithms.ES256];

        // Trusting an authority for tls_client_auth, so the profile alone decides which methods are listed
        using var authority = TestCertificateAuthority.Create();
        var tenant = new TestIssuer
        {
            DefaultSecurityProfile = profile,
            TlsClientAuthCertificateAuthorities = [authority.RootEncoded],
        }.ToTenant();

        var accepted = new List<string>();
        foreach (var method in methods)
        {
            var client = new ClientInfo(TestConstants.DefaultClientId)
            {
                TokenEndpointAuthMethod = method,
                AllowedGrantTypes = [GrantTypes.ClientCredentials],
                AllowedResponseTypes = [],
                TlsClientCertificateBoundAccessTokens = true,
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
                AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            };
            var authenticated = await AuthenticatorOver(client).TryAuthenticateClientAsync(tenant, new ClientRequest(), Clients);
            if (authenticated.TryGetSuccess(out _))
                accepted.Add(method);
        }

        var algorithms = new Mock<IJwtAlgorithmsProvider>();
        algorithms.Setup(a => a.TokenEndpointAuthSigningAlgValuesSupported).Returns(signing);
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.Revocation | OidcEndpoints.Introspection,
        });
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported).Returns(methods);
        var handler = new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            Mock.Of<IAuthorizationMetadataProvider>(),
            Mock.Of<IScopeClaimsProvider>(),
            Mock.Of<IScopesAndClaimsProvider>(),
            algorithms.Object,
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            [],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);

        var document = await handler.HandleAsync(tenant);

        var admittedAlgorithms = signing
            .Where(SecurityProfileRequirements.For(tenant, client: null).PermitsSigningAlgorithm)
            .ToArray();
        string[]? AlgorithmsFor(IEnumerable<string> listed)
            => listed.Any(method => method is ClientAuthenticationMethods.ClientSecretJwt
                or ClientAuthenticationMethods.PrivateKeyJwt)
                ? admittedAlgorithms
                : null;

        var introspection = accepted.Where(IntrospectionCallers.Admit).ToArray();
        Assert.Equal(accepted, document.TokenEndpointAuthMethodsSupported);
        Assert.Equal(AlgorithmsFor(accepted), document.TokenEndpointAuthSigningAlgValuesSupported);
        Assert.Equal(accepted, document.RevocationEndpointAuthMethodsSupported);
        Assert.Equal(AlgorithmsFor(accepted), document.RevocationEndpointAuthSigningAlgValuesSupported);
        Assert.Equal(introspection, document.IntrospectionEndpointAuthMethodsSupported);
        Assert.Equal(AlgorithmsFor(introspection), document.IntrospectionEndpointAuthSigningAlgValuesSupported);
    }

    // RFC 8414 section 2 requires the algorithms beside a JWT-based method, and an empty list is omitted
    // (OpenID Connect Discovery 1.0 section 4.2).
    [Theory]
    [InlineData(ClientSecurityProfile.None, ClientAuthenticationMethods.ClientSecretBasic, false)]
    [InlineData(ClientSecurityProfile.None, ClientAuthenticationMethods.ClientSecretJwt, true)]
    [InlineData(ClientSecurityProfile.None, ClientAuthenticationMethods.PrivateKeyJwt, true)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAuthenticationMethods.PrivateKeyJwt, false)]
    public async Task TheDocument_ListsAssertionAlgorithms_OnlyBesideAMethodSigningAnAssertion(
        ClientSecurityProfile profile,
        string method,
        bool listed)
    {
        var algorithms = new Mock<IJwtAlgorithmsProvider>();
        algorithms.Setup(a => a.TokenEndpointAuthSigningAlgValuesSupported).Returns([SigningAlgorithms.RS256]);
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.Revocation | OidcEndpoints.Introspection,
        });
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([method, ClientAuthenticationMethods.TlsClientAuth]);
        var handler = new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            Mock.Of<IAuthorizationMetadataProvider>(),
            Mock.Of<IScopeClaimsProvider>(),
            Mock.Of<IScopesAndClaimsProvider>(),
            algorithms.Object,
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            [],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);

        var document = await handler.HandleAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant());

        string[]? expected = listed ? [SigningAlgorithms.RS256] : null;
        Assert.Equal(expected, document.TokenEndpointAuthSigningAlgValuesSupported);
        Assert.Equal(expected, document.RevocationEndpointAuthSigningAlgValuesSupported);
        Assert.Equal(expected, document.IntrospectionEndpointAuthSigningAlgValuesSupported);
    }

    // OpenID Connect Discovery 1.0 section 4.2: "Claims with zero elements MUST be omitted from the response".
    [Fact]
    public async Task TheDocument_ListsNoMethods_WhereTheProfileAdmitsNone()
    {
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.Revocation | OidcEndpoints.Introspection,
        });
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.None, ClientAuthenticationMethods.ClientSecretBasic]);
        var handler = new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            Mock.Of<IAuthorizationMetadataProvider>(),
            Mock.Of<IScopeClaimsProvider>(),
            Mock.Of<IScopesAndClaimsProvider>(),
            Mock.Of<IJwtAlgorithmsProvider>(),
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            [],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);

        var document = await handler.HandleAsync(
            new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant());

        Assert.Null(document.TokenEndpointAuthMethodsSupported);
        Assert.Null(document.RevocationEndpointAuthMethodsSupported);
        Assert.Null(document.IntrospectionEndpointAuthMethodsSupported);
    }

    // The credential check passes, and service tokens are signed PS256, which every profile admits.
    private static SecurityProfileClientAuthenticator AuthenticatorOver(ClientInfo client)
    {
        var inner = new Mock<IClientAuthenticator>();
        inner.Setup(a => a.TryAuthenticateClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(client);
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;
        options.ServiceTokens.RefreshToken.Signing.Algorithm = SigningAlgorithms.PS256;

        return new SecurityProfileClientAuthenticator(
            inner.Object,
            NullLogger<SecurityProfileClientAuthenticator>.Instance,
            new ClientEncryptionKeyResolver(
                new ProfiledJwtIssuer(Mock.Of<IJsonWebTokenCreator>(MockBehavior.Strict), TestEncryptionAlgorithms.Every),
                Mock.Of<IClientKeysProvider>(MockBehavior.Strict),
                TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
            Options.Create(options));
    }

    private const string RsaDeclaringOaep256 = nameof(RsaDeclaringOaep256);
    private const string RsaDeclaringNone = nameof(RsaDeclaringNone);
    private const string EllipticCurveDeclaringNone = nameof(EllipticCurveDeclaringNone);
    private const string SymmetricOnly = nameof(SymmetricOnly);
    private const string NoKey = nameof(NoKey);

    private static readonly Dictionary<string, Func<JsonWebKey[]>> KeySets = new()
    {
        [RsaDeclaringOaep256] = () =>
            [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)],
        [RsaDeclaringNone] = () => [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption)],
        [EllipticCurveDeclaringNone] = () =>
        [
            JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, EncryptionAlgorithms.KeyManagement.EcdhEs)
                with { Algorithm = null },
        ],
        [SymmetricOnly] = () =>
        [
            new OctetJsonWebKey { KeyId = "service-tokens", KeyValue = new byte[32], Usage = PublicKeyUsages.Encryption },
        ],
        [NoKey] = () => [],
    };

    // A key declaring an algorithm opens only it (RFC 8725 section 3.1), one declaring none what its material
    // performs, and a symmetric key may not be in the JWK set (OpenID Connect Discovery 1.0 section 3).
    [Theory]
    [InlineData(RsaDeclaringOaep256, new[] { EncryptionAlgorithms.KeyManagement.RsaOaep256 })]
    [InlineData(
        RsaDeclaringNone,
        new[]
        {
            EncryptionAlgorithms.KeyManagement.Rsa1_5,
            EncryptionAlgorithms.KeyManagement.RsaOaep,
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
        })]
    [InlineData(EllipticCurveDeclaringNone, new[] { EncryptionAlgorithms.KeyManagement.EcdhEs })]
    [InlineData(SymmetricOnly, null)]
    [InlineData(NoKey, null)]
    public async Task TheDocument_ListsTheRequestObjectAlgorithmsTheTenantsKeysOpen(string keys, string[]? expected)
    {
        var handler = HandlerFor(KeysProviderOf(KeySets[keys]()));

        var document = await handler.HandleAsync(SingleIssuer.Tenant);

        Assert.Equal(expected, document.RequestObjectEncryptionAlgValuesSupported);
        Assert.Equal(
            expected is null ? null : [EncryptionAlgorithms.ContentEncryption.Aes256Gcm],
            document.RequestObjectEncryptionEncValuesSupported);
    }

    [Fact]
    public async Task TheDocument_ListsNoRequestObjectEncryption_WhenRequestObjectsAreNotAccepted()
    {
        var handler = HandlerFor(
            Mock.Of<IAuthServiceKeysProvider>(MockBehavior.Strict),
            requestParameterSupported: false);

        var document = await handler.HandleAsync(SingleIssuer.Tenant);

        Assert.Null(document.RequestObjectEncryptionAlgValuesSupported);
        Assert.Null(document.RequestObjectEncryptionEncValuesSupported);
    }

    [Theory]
    [InlineData(false, null, false)]
    [InlineData(true, null, true)]
    [InlineData(true, ClientSecurityProfile.Fapi2, false)]
    public async Task TheDocument_ListsPlainWhereAClientIsAcceptedWithIt(
        bool plainPkceAllowed, ClientSecurityProfile? securityProfile, bool listed)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            PlainPkceAllowed = plainPkceAllowed,
            SecurityProfile = securityProfile,
        };
        var tenant = new TestIssuer { Clients = [client] }.ToTenant();
        var handler = HandlerFor(KeysProviderOf(), new AuthorizationMetadataProvider([]));

        var document = await handler.HandleAsync(tenant);
        var refusal = await new PkceValidator(Mock.Of<IAuthorizationValueReuseDetector>())
            .ValidateAsync(tenant, PlainChallengeOf(client));

        Assert.Contains(CodeChallengeMethods.S256, document.CodeChallengeMethodsSupported!);
        Assert.Equal(listed, document.CodeChallengeMethodsSupported!.Contains(CodeChallengeMethods.Plain));
        Assert.Equal(listed, refusal is null);
    }

    private static AuthorizationValidationContext PlainChallengeOf(ClientInfo client)
    {
        var request = new AuthorizationRequest
        {
            ClientId = client.ClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            CodeChallenge = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            CodeChallengeMethod = CodeChallengeMethods.Plain,
        };
        return new AuthorizationValidationContext(request)
        {
            Clients = Clients,
            ClientInfo = client,
            ResponseMode = ResponseModes.Query,
            ValidRedirectUri = request.RedirectUri,
        };
    }

    // Answers for the test's tenant alone, so asking for another tenant's keys fails the test.
    private static IAuthServiceKeysProvider KeysProviderOf(params JsonWebKey[] keys)
    {
        var provider = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        provider
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, false))
            .Returns(() => keys.ToAsyncEnumerable());
        return provider.Object;
    }

    private static ConfigurationHandler HandlerFor(IAuthServiceKeysProvider keys, bool requestParameterSupported = true)
    {
        var metadata = new Mock<IAuthorizationMetadataProvider>();
        metadata.Setup(m => m.RequestParameterSupported).Returns(requestParameterSupported);
        return HandlerFor(keys, metadata.Object);
    }

    private static ConfigurationHandler HandlerFor(
        IAuthServiceKeysProvider keys,
        IAuthorizationMetadataProvider metadata,
        IScopesAndClaimsProvider? scopesAndClaims = null,
        IAuthenticationCompletionHandler? cibaCompletionHandler = null)
    {
        var algorithms = new Mock<IJwtAlgorithmsProvider>();
        algorithms.Setup(a => a.RequestObjectEncryptionAlgValuesSupported).Returns(
        [
            EncryptionAlgorithms.KeyManagement.Rsa1_5,
            EncryptionAlgorithms.KeyManagement.RsaOaep,
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            EncryptionAlgorithms.KeyManagement.EcdhEs,
            EncryptionAlgorithms.KeyManagement.Aes256KW,
            EncryptionAlgorithms.KeyManagement.Dir,
        ]);
        algorithms.Setup(a => a.RequestObjectEncryptionEncValuesSupported)
            .Returns([EncryptionAlgorithms.ContentEncryption.Aes256Gcm]);
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.Setup(o => o.Value).Returns(new OidcOptions());
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported).Returns([]);

        return new ConfigurationHandler(
            options.Object,
            SingleIssuer.LicensedCatalog,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            metadata,
            Mock.Of<IScopeClaimsProvider>(),
            scopesAndClaims ?? Mock.Of<IScopesAndClaimsProvider>(),
            algorithms.Object,
            keys,
            cibaCompletionHandler is null ? [] : [cibaCompletionHandler],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>(), TestEncryptionAlgorithms.Every);
    }
}
