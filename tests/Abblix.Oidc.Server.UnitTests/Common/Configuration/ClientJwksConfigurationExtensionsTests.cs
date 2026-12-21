// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.IO;
using System.Linq;
using System.Text;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class ClientJwksConfigurationExtensionsTests
{
    [Fact]
    public void AssignsJwks_WhenSectionPresentAndJwksNull()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "test-client",
                  "Jwks": {
                    "Keys": [
                      {
                        "kty": "RSA",
                        "kid": "k1",
                        "use": "sig",
                        "alg": "RS256",
                        "n": "AQAB",
                        "e": "AQAB"
                      }
                    ]
                  }
                }
              ]
            }
            """;
        var clients = ApplyConfig(json, new ClientInfo("test-client"));

        var jwks = clients.Single().Jwks;
        Assert.NotNull(jwks);
        var key = Assert.IsType<RsaJsonWebKey>(jwks.Keys.Single());
        Assert.Equal("k1", key.KeyId);
        Assert.Equal("sig", key.Usage);
        Assert.Equal("RS256", key.Algorithm);
    }

    [Fact]
    public void SkipsAssignment_WhenJwksAlreadyPopulated()
    {
        var existing = new JsonWebKeySet([new RsaJsonWebKey { KeyId = "preset" }]);
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "test-client",
                  "Jwks": {
                    "Keys": [
                      { "kty": "RSA", "kid": "would-be-overwritten", "n": "AQAB", "e": "AQAB" }
                    ]
                  }
                }
              ]
            }
            """;
        var clients = ApplyConfig(json, new ClientInfo("test-client") { Jwks = existing });

        Assert.Same(existing, clients.Single().Jwks);
        Assert.Equal("preset", clients.Single().Jwks!.Keys.Single().KeyId);
    }

    [Fact]
    public void SkipsAssignment_WhenClientIdInConfigHasNoMatchInOptions()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "config-only-client",
                  "Jwks": {
                    "Keys": [{ "kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB" }]
                  }
                }
              ]
            }
            """;
        var clients = ApplyConfig(json, new ClientInfo("different-client"));

        Assert.Null(clients.Single().Jwks);
    }

    [Fact]
    public void LeavesJwksNull_WhenNoJwksSection()
    {
        const string json = """
            {
              "Clients": [
                { "ClientId": "test-client", "TokenEndpointAuthMethod": "none" }
              ]
            }
            """;
        var clients = ApplyConfig(json, new ClientInfo("test-client"));

        Assert.Null(clients.Single().Jwks);
    }

    [Fact]
    public void DispatchesByKty_ResolvesConcreteSubtypes()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "rsa-client",
                  "Jwks": {
                    "Keys": [{ "kty": "RSA", "kid": "r", "n": "AQAB", "e": "AQAB" }]
                  }
                },
                {
                  "ClientId": "ec-client",
                  "Jwks": {
                    "Keys": [
                      { "kty": "EC", "kid": "e", "crv": "P-256", "x": "AQAB", "y": "AQAB" }
                    ]
                  }
                }
              ]
            }
            """;
        var clients = ApplyConfig(json,
            new ClientInfo("rsa-client"),
            new ClientInfo("ec-client"));

        var rsa = clients.First(c => c.ClientId == "rsa-client").Jwks!.Keys.Single();
        var ec = clients.First(c => c.ClientId == "ec-client").Jwks!.Keys.Single();
        Assert.IsType<RsaJsonWebKey>(rsa);
        Assert.IsType<EllipticCurveJsonWebKey>(ec);
    }

    [Fact]
    public void AcceptsPascalCasePropertyNames_AsWellAsLowercase()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "pascal-client",
                  "Jwks": {
                    "Keys": [
                      {
                        "Kty": "RSA",
                        "Kid": "pk",
                        "Use": "sig",
                        "Alg": "RS256",
                        "N": "AQAB",
                        "E": "AQAB"
                      }
                    ]
                  }
                }
              ]
            }
            """;
        var clients = ApplyConfig(json, new ClientInfo("pascal-client"));

        var key = Assert.IsType<RsaJsonWebKey>(clients.Single().Jwks!.Keys.Single());
        Assert.Equal("pk", key.KeyId);
    }

    [Fact]
    public void Throws_WhenJwksKtyIsUnknown()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "broken",
                  "Jwks": { "Keys": [{ "kty": "UNKNOWN_TYPE" }] }
                }
              ]
            }
            """;
        Assert.Throws<InvalidOperationException>(() => ApplyConfig(json, new ClientInfo("broken")));
    }

    [Fact]
    public void Throws_WhenJwksKtyIsMissing()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "missing-kty",
                  "Jwks": { "Keys": [{ "kid": "no-kty" }] }
                }
              ]
            }
            """;
        Assert.Throws<InvalidOperationException>(() => ApplyConfig(json, new ClientInfo("missing-kty")));
    }

    [Fact]
    public void LoadsFromAppsettingsJsonFile()
    {
        var path = Path.Combine(Path.GetTempPath(), $"appsettings-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(path, """
                {
                  "Clients": [
                    {
                      "ClientId": "from-file-client",
                      "TokenEndpointAuthMethod": "private_key_jwt",
                      "Jwks": {
                        "Keys": [
                          {
                            "kty": "RSA",
                            "kid": "file-k1",
                            "use": "sig",
                            "alg": "PS256",
                            "n": "AQAB",
                            "e": "AQAB"
                          }
                        ]
                      }
                    }
                  ]
                }
                """);

            var config = new ConfigurationBuilder()
                .AddJsonFile(path, optional: false)
                .Build();

            var clients = new[] { new ClientInfo("from-file-client") }
                .WithJwksFromConfiguration(config.GetSection("Clients"));

            var jwks = clients.Single().Jwks;
            Assert.NotNull(jwks);
            var key = Assert.IsType<RsaJsonWebKey>(jwks.Keys.Single());
            Assert.Equal("file-k1", key.KeyId);
            Assert.Equal("PS256", key.Algorithm);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    // A host's derived record must get the result back into its typed Clients array without a cast.
    public sealed record DerivedClientInfo(string ClientId) : ClientInfo(ClientId)
    {
        public string? Label { get; init; }
    }

    [Fact]
    public void Generic_PreservesDerivedArrayType_AcrossCallsite()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "derived-client",
                  "Jwks": {
                    "Keys": [{ "kty": "RSA", "kid": "dk", "n": "AQAB", "e": "AQAB" }]
                  }
                }
              ]
            }
            """;
        var config = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build();

        DerivedClientInfo[] source = [new DerivedClientInfo("derived-client") { Label = "preserved" }];

        DerivedClientInfo[] result = source.WithJwksFromConfiguration(config.GetSection("Clients"));

        var derived = Assert.Single(result);
        Assert.Equal("preserved", derived.Label);
        Assert.NotNull(derived.Jwks);
        Assert.Equal("dk", derived.Jwks.Keys.Single().KeyId);
    }

    // On .NET 10 the binder pre-creates a non-null JsonWebKeySet with empty Keys, as it cannot build
    // the polymorphic keys; such a set still needs binding.
    public sealed class SettingsLike
    {
        public ClientInfo[] Clients { get; set; } = [];
    }

    [Fact]
    public void EndToEndConfigGet_NetTenBinder_PrePopulatesEmptyJwks_BindOverwrites()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "oidf-fapi2-test",
                  "TokenEndpointAuthMethod": "private_key_jwt",
                  "RequireDPoP": true,
                  "Jwks": {
                    "keys": [
                      {
                        "kty": "RSA",
                        "kid": "abblix-fapi2-client1-3c896038",
                        "use": "sig",
                        "alg": "PS256",
                        "n": "ulOIreKtMsORZrW2pI1obZ67NEV649xerW6Q9LNzOgQ0RUGrpNBub-AA2GqPWH0EgZ13BEXIHviqlk3BD94335ULNWiTbEL_vQso0xDmSBaRoRd5flEsjjcnAVt7bvkK_pLvpZgDZg869e6hG1zKuHD5Oa4CBfwg1F6Zy4uT_SwiKgEyAzOeGjZVO5Zcg17iIJll4tRB0D4pXNNrL9pW1Aih7EfKZZwffuPHMjvo57R4vyHglwuoA8Mcrf7oeuQIVVjOjZF-sFD-KVdNXuFPeWKjuIpu4_nRBLebcn6KHU276kXZtKYxrk-SpKoej1BYlvuKrWLwOvaFpH4fc9DHHQ",
                        "e": "AQAB"
                      }
                    ]
                  }
                }
              ]
            }
            """;

        var config = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build();

        var settings = config.Get<SettingsLike>();
        Assert.NotNull(settings);
        Assert.Single(settings.Clients);
        Assert.Equal("oidf-fapi2-test", settings.Clients[0].ClientId);

        Assert.NotNull(settings.Clients[0].Jwks);
        Assert.Empty(settings.Clients[0].Jwks!.Keys);

        // The line a host must add: the binder cannot fill the polymorphic key entries.
        settings.Clients = settings.Clients.WithJwksFromConfiguration(config.GetSection("Clients"));

        var jwksAfter = settings.Clients[0].Jwks;
        Assert.NotNull(jwksAfter);
        var key = Assert.IsType<RsaJsonWebKey>(jwksAfter.Keys.Single());
        Assert.Equal("abblix-fapi2-client1-3c896038", key.KeyId);
        Assert.Equal("PS256", key.Algorithm);
        Assert.Equal("sig", key.Usage);
        Assert.NotNull(key.Modulus);
        Assert.NotEmpty(key.Modulus);
    }

    [Fact]
    public void ConsumerSettingsShape_BindsLowercaseKeysWithRealRsaModulus()
    {
        const string json = """
            {
              "Clients": [
                {
                  "ClientId": "oidf-fapi2-test",
                  "Jwks": {
                    "keys": [
                      {
                        "kty": "RSA",
                        "kid": "abblix-fapi2-client1-3c896038",
                        "use": "sig",
                        "alg": "PS256",
                        "n": "ulOIreKtMsORZrW2pI1obZ67NEV649xerW6Q9LNzOgQ0RUGrpNBub-AA2GqPWH0EgZ13BEXIHviqlk3BD94335ULNWiTbEL_vQso0xDmSBaRoRd5flEsjjcnAVt7bvkK_pLvpZgDZg869e6hG1zKuHD5Oa4CBfwg1F6Zy4uT_SwiKgEyAzOeGjZVO5Zcg17iIJll4tRB0D4pXNNrL9pW1Aih7EfKZZwffuPHMjvo57R4vyHglwuoA8Mcrf7oeuQIVVjOjZF-sFD-KVdNXuFPeWKjuIpu4_nRBLebcn6KHU276kXZtKYxrk-SpKoej1BYlvuKrWLwOvaFpH4fc9DHHQ",
                        "e": "AQAB"
                      }
                    ]
                  }
                }
              ]
            }
            """;
        var clients = ApplyConfig(json, new ClientInfo("oidf-fapi2-test"));

        var jwks = clients.Single().Jwks;
        Assert.NotNull(jwks);
        var key = Assert.IsType<RsaJsonWebKey>(jwks.Keys.Single());
        Assert.Equal("abblix-fapi2-client1-3c896038", key.KeyId);
        Assert.Equal("sig", key.Usage);
        Assert.Equal("PS256", key.Algorithm);
    }

    private static ClientInfo[] ApplyConfig(string json, params ClientInfo[] clients)
    {
        var config = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build();

        return clients.WithJwksFromConfiguration(config.GetSection("Clients"));
    }
}
