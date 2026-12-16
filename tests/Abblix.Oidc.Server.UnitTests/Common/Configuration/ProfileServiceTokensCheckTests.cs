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

// FAPI 1.0 Part 2 section 8.6 (PS256 or ES256) and FAPI 2.0 section 5.4.1 (also EdDSA) bind the
// tokens the server signs for itself, with the algorithm the deployment configures.
public class ProfileServiceTokensCheckTests
{
    private static OidcOptions OptionsSigningWith(string algorithm)
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = algorithm;
        options.ServiceTokens.RefreshToken.Signing.Algorithm = algorithm;
        options.ServiceTokens.RegistrationAccessToken.Signing.Algorithm = algorithm;
        options.ServiceTokens.InitialAccessToken.Signing.Algorithm = algorithm;
        return options;
    }

    private static TenantDefinition Tenant(ClientSecurityProfile profile, params ClientInfo[] clients) => new TestIssuer
    {
        DefaultSecurityProfile = profile,
        Clients = clients,
    }.ToTenant();

    [Fact]
    public void AFapiTenant_SigningItsOwnTokensRs256_IsRefused()
    {
        var check = new ProfileServiceTokensCheck();

        Assert.Equal(4, check.Check([Tenant(ClientSecurityProfile.Fapi1Advanced)], new OidcOptions()).Count());
        Assert.Empty(check.Check([Tenant(ClientSecurityProfile.Fapi1Advanced)], OptionsSigningWith(SigningAlgorithms.PS256)));
    }

    // A client naming a profile has its access tokens signed with the deployment's algorithm, so it
    // holds the tenant to that profile too.
    [Fact]
    public void AClientNamingAFapiProfile_HoldsTheTenantsOwnTokensToIt()
    {
        var check = new ProfileServiceTokensCheck();
        var fapiClient = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = ClientSecurityProfile.Fapi2 };

        Assert.NotEmpty(check.Check([Tenant(ClientSecurityProfile.None, fapiClient)], new OidcOptions()));
        Assert.Empty(check.Check([Tenant(ClientSecurityProfile.None, new ClientInfo("plain"))], new OidcOptions()));
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5 for any JWE. A tenant key declaring it with no
    // algorithm named is left to the formatter, which passes such a key over.
    [Theory]
    [InlineData(null, EncryptionAlgorithms.KeyManagement.Rsa1_5, false, true)]
    [InlineData(true, EncryptionAlgorithms.KeyManagement.Rsa1_5, false, true)]
    [InlineData(null, null, true, false)]
    [InlineData(false, EncryptionAlgorithms.KeyManagement.Rsa1_5, true, false)]
    [InlineData(null, EncryptionAlgorithms.KeyManagement.RsaOaep256, true, false)]
    public void AFapiTenant_EncryptingItsOwnTokensRsa1_5_IsRefused(
        bool? encrypt, string? algorithm, bool tenantKeyDeclaresRsa1_5, bool refused)
    {
        var options = OptionsSigningWith(SigningAlgorithms.PS256);
        foreach (var token in new[]
                 {
                     options.ServiceTokens.AccessToken, options.ServiceTokens.RefreshToken,
                     options.ServiceTokens.RegistrationAccessToken, options.ServiceTokens.InitialAccessToken,
                 })
        {
            token.Encrypt = encrypt;
            token.Encryption.Algorithm = algorithm;
        }
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        key.Algorithm = tenantKeyDeclaresRsa1_5 ? EncryptionAlgorithms.KeyManagement.Rsa1_5 : null;
        var tenant = new TestIssuer
        {
            DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced,
            EncryptionKeys = [key],
        }.ToTenant();

        Assert.Equal(refused, new ProfileServiceTokensCheck().Check([tenant], options).Any());
    }
}
