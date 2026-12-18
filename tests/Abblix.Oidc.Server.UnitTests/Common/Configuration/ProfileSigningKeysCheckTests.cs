// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class ProfileSigningKeysCheckTests
{
    private static ClientInfo Client(string algorithm) => new(TestConstants.DefaultClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        IdentityTokenSignedResponseAlgorithm = algorithm,
        AuthorizationSignedResponseAlgorithm = algorithm,
    };

    private static TenantDefinition Tenant(JsonWebKey key, ClientInfo client) => new TestIssuer
    {
        DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced,
        SigningKeys = [key],
        Clients = [client],
    }.ToTenant();

    private static EllipticCurveJsonWebKey Ec()
        => JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);

    [Fact]
    public void AClientConfiguredForAnAlgorithmNoKeyProduces_IsRefused()
    {
        var check = new ProfileSigningKeysCheck(Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered);
        var options = new OidcOptions();

        Assert.NotEmpty(check.Check([Tenant(Ec(), Client(SigningAlgorithms.PS256))], options).ToList());
        Assert.Empty(check.Check([Tenant(Ec(), Client(SigningAlgorithms.ES256))], options).ToList());
        Assert.Empty(check.Check(
            [Tenant(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), Client(SigningAlgorithms.PS256))],
            options).ToList());
    }

    // Algorithms are judged only where the client can be issued what they sign; a redirect URI alone
    // lets it be sent a signed authorization error response.
    [Theory]
    [InlineData(GrantTypes.ClientCredentials, false, false)]
    [InlineData(GrantTypes.Ciba, false, true)]
    [InlineData(GrantTypes.ClientCredentials, true, true)]
    public void AClientNeverIssuedTheJwt_IsNotJudgedForItsAlgorithm(string grantType, bool redirectUri, bool refused)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedResponseTypes = [],
            AllowedGrantTypes = [grantType],
            RedirectUris = redirectUri ? [TestConstants.DefaultRedirectUri] : [],
        };

        var refusals = new ProfileSigningKeysCheck(Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered).Check([Tenant(Ec(), client)], new OidcOptions()).ToList();

        Assert.Equal(refused, refusals.Count > 0);
    }

    // A client without a response type can still be sent a logout token for a session it joined while
    // it had one, signed with its ID token algorithm.
    [Fact]
    public void AClientWithBackChannelLogout_IsJudgedForItsIdTokenAlgorithm()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedResponseTypes = [],
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            BackChannelLogout = new BackChannelLogoutOptions(TestConstants.DefaultRedirectUri),
        };

        Assert.NotEmpty(new ProfileSigningKeysCheck(Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered).Check([Tenant(Ec(), client)], new OidcOptions()));
    }
}
