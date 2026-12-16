// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

// Only the settings' provider with no custodian and no signing key is refused: a host provider's
// store may be unreachable at boot, and a half-wired custodian is refused elsewhere.
public class TenantKeysCheckTests
{
    // Without the refusal the tenant comes up healthy and publishes an empty JWKS for relying parties
    // to cache.
    [Fact]
    public void Check_KeysFromSettingsWithoutASigningKey_Refuses()
    {
        using var serviceProvider = BuildHost();

        var refusal = Assert.Single(new TenantKeysCheck(serviceProvider).Check([Tenant()], new OidcOptions()));

        Assert.Equal("acme", Assert.Single(refusal.TenantIds));
        Assert.Contains(nameof(TenantDefinition.SigningKeys), refusal.Message);
    }

    [Fact]
    public void Check_KeysFromSettingsWithASigningKey_Passes()
    {
        using var serviceProvider = BuildHost();
        var tenant = Tenant(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature));

        Assert.Empty(new TenantKeysCheck(serviceProvider).Check([tenant], new OidcOptions()));
    }

    [Fact]
    public void Check_HostSuppliedProvider_PassesWithoutProbing()
    {
        var provider = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        using var serviceProvider = BuildHost(services => services.AddSingleton(provider.Object));

        var refusals = new TenantKeysCheck(serviceProvider).Check([Tenant()], new OidcOptions()).ToList();

        Assert.Empty(refusals);
        provider.VerifyNoOtherCalls();
    }

    [Fact]
    public void Check_WithCustodianRegistered_LeavesTheDecisionToPlacement()
    {
        using var serviceProvider = BuildHost(services => services.AddSingleton(Mock.Of<IKeyCustodian>()));

        // No signing key and yet no refusal: with a custodian present the placement machinery, not this check, is
        // the authority on whether the arrangement is complete.
        Assert.Empty(new TenantKeysCheck(serviceProvider).Check([Tenant()], new OidcOptions()));
    }

    [Theory]
    [InlineData("globex", false, false)]
    [InlineData("globex", true, false)]
    [InlineData("globex", false, true)]
    public void Check_OneKeyDeclaredByTwoTenants_RefusesBoth(string otherId, bool otherKeyId, bool asEncryption)
    {
        using var serviceProvider = BuildHost();
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var copy = otherKeyId ? key with { KeyId = "another" } : key;
        var other = new TenantDefinition
        {
            Id = otherId,
            Issuer = new Uri("https://other.example.com"),
            SigningKeys = asEncryption ? [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)] : [copy],
            EncryptionKeys = asEncryption ? [copy] : [],
        };

        var refusal = Assert.Single(new TenantKeysCheck(serviceProvider).Check([Tenant(key), other], new OidcOptions()));

        Assert.Equal(["acme", otherId], refusal.TenantIds);
        var partyMessage = Assert.IsType<string>(refusal.PartyMessage);
        Assert.All(refusal.TenantIds, id => Assert.DoesNotContain(id, partyMessage, StringComparison.Ordinal));
    }

    [Fact]
    public void Check_OneKeyDeclaredTwiceByOneTenant_Passes()
    {
        using var serviceProvider = BuildHost();
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var tenant = new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri("https://auth.example.com"),
            SigningKeys = [key, key],
            EncryptionKeys = [key],
        };

        Assert.Empty(new TenantKeysCheck(serviceProvider).Check([tenant], new OidcOptions()));
    }

    public static TheoryData<JsonWebKey, bool> KeysLackingAMemberTheirTypeRequires()
    {
        JsonWebKey[] keys =
        [
            new RsaJsonWebKey { KeyId = "incomplete", Exponent = [1, 0, 1] },
            new EllipticCurveJsonWebKey { KeyId = "incomplete", X = [1], Y = [2] },
            new OctetJsonWebKey { KeyId = "incomplete" },
        ];

        var rows = new TheoryData<JsonWebKey, bool>();
        foreach (var key in keys)
        {
            rows.Add(key, false);
            rows.Add(key, true);
        }

        return rows;
    }

    [Theory]
    [MemberData(nameof(KeysLackingAMemberTheirTypeRequires))]
    public void Check_AKeyLackingAMemberItsTypeRequires_RefusesItsTenantAlone(JsonWebKey incomplete, bool asEncryption)
    {
        using var serviceProvider = BuildHost();
        var broken = new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri("https://auth.example.com"),
            SigningKeys = asEncryption
                ? [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)]
                : [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), incomplete],
            EncryptionKeys = asEncryption ? [incomplete] : [],
        };
        var served = new TenantDefinition
        {
            Id = "globex",
            Issuer = new Uri("https://other.example.com"),
            SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        };

        var refusal = Assert.Single(new TenantKeysCheck(serviceProvider).Check([broken, served], new OidcOptions()));

        Assert.Equal(["acme"], refusal.TenantIds);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Check_ATenantsIncompleteKeys_RefuseItOnce(bool withKeyId)
    {
        using var serviceProvider = BuildHost();
        JsonWebKey[] incomplete = withKeyId
            ? [new RsaJsonWebKey { KeyId = "rsa", Exponent = [1, 0, 1] }, new OctetJsonWebKey { KeyId = "oct" }]
            : [new RsaJsonWebKey { Exponent = [1, 0, 1] }];
        var broken = Tenant([JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), ..incomplete]);

        var refusal = Assert.Single(new TenantKeysCheck(serviceProvider).Check([broken], new OidcOptions()));

        Assert.Equal(["acme"], refusal.TenantIds);
    }

    // RFC 7518 sections 3.2 and 3.3 set minimum key sizes; unchecked, an undersized key reads as a
    // missing one at the first token.
    [Theory]
    [MemberData(nameof(UndersizedSigningKeys))]
    public void Check_AnUndersizedSigningKey_RefusesItsTenant(JsonWebKey undersized)
    {
        using var serviceProvider = BuildHost();
        var tenant = Tenant(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), undersized);

        var refusal = Assert.Single(new TenantKeysCheck(serviceProvider).Check([tenant], new OidcOptions()));

        Assert.Equal(["acme"], refusal.TenantIds);
    }

    public static TheoryData<JsonWebKey> UndersizedSigningKeys() =>
    [
        // The key factory refuses to create an RSA key this short, so its modulus is written out: 1024 bits
        new RsaJsonWebKey { KeyId = "short-rsa", Exponent = [1, 0, 1], Modulus = [0x80, .. new byte[127]] },
        new OctetJsonWebKey { KeyId = "short-hs256", KeyValue = new byte[16] },
        new OctetJsonWebKey { KeyId = "short-hs512", Algorithm = SigningAlgorithms.HS512, KeyValue = new byte[32] },
    ];

    private static TenantDefinition Tenant(params JsonWebKey[] signingKeys) => new()
    {
        Id = "acme",
        Issuer = new Uri("https://auth.example.com"),
        SigningKeys = signingKeys,
    };

    // The host-supplied registration runs first, as a host registers its provider before calling the
    // library.
    private static ServiceProvider BuildHost(Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddOptions();
        services.AddSingleton(SingleIssuer.Accessor);
        configure?.Invoke(services);
        services.AddAuthServiceJwt();
        return services.BuildServiceProvider();
    }
}
