// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Configuration;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using ConfigurationResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Configuration;

/// <summary>
/// Unit tests for <see cref="ConfigurationHandler"/>.
/// </summary>
public class ConfigurationHandlerTests
{
    // FAPI 2.0 section 5.3.2.1 admits only mutual TLS and private_key_jwt. The client is otherwise admissible, so its
    // method alone decides, and an undefined profile gets every control.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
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
        var options = new OidcOptions { DefaultSecurityProfile = profile };

        var accepted = new List<string>();
        foreach (var method in methods)
        {
            var client = new ClientInfo("client-1")
            {
                TokenEndpointAuthMethod = method,
                AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                AllowedResponseTypes = [[ResponseTypes.Code]],
                TlsClientCertificateBoundAccessTokens = true,
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            };
            var inner = new Mock<IClientAuthenticator>();
            inner.Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>())).ReturnsAsync(client);
            var authenticator = new SecurityProfileClientAuthenticator(
                inner.Object, Options.Create(options), NullLogger<SecurityProfileClientAuthenticator>.Instance);
            if (await authenticator.TryAuthenticateClientAsync(new ClientRequest()) is not null)
                accepted.Add(method);
        }

        var document = await DocumentAsync(options, methods);

        Assert.Equal(accepted, document.TokenEndpointAuthMethodsSupported);
    }

    // RFC 8705 section 3.3: bound tokens are advertised where a client can authenticate over mutual TLS
    [Theory]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, true)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, null)]
    public async Task TheDocument_AdvertisesBoundTokens_BesideAMutualTlsMethod(string method, bool? advertised)
    {
        var document = await DocumentAsync(new OidcOptions(), [method]);

        Assert.Equal(advertised, document.TlsClientCertificateBoundAccessTokens);
    }

    private static Task<ConfigurationResponse> DocumentAsync(OidcOptions options, string[] methods)
    {
        var snapshot = new Mock<IOptionsSnapshot<OidcOptions>>();
        snapshot.Setup(o => o.Value).Returns(options);
        var issuer = new Mock<IIssuerProvider>();
        issuer.Setup(i => i.GetIssuer()).Returns(TestConstants.DefaultIssuer.OriginalString);
        var clientAuthenticator = new Mock<IClientAuthenticator>();
        clientAuthenticator.Setup(a => a.ClientAuthenticationMethodsSupported).Returns(methods);

        return new ConfigurationHandler(
            snapshot.Object,
            issuer.Object,
            Mock.Of<ILogoutNotifier>(),
            clientAuthenticator.Object,
            Mock.Of<IAuthorizationMetadataProvider>(),
            Mock.Of<IScopesAndClaimsProvider>(),
            Mock.Of<IJwtAlgorithmsProvider>(),
            [],
            Mock.Of<IAcrMetadataProvider>(),
            Mock.Of<IAuthorizationDetailsMetadataProvider>()).HandleAsync();
    }
}
