// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

// The configuration binder adds to a collection that already holds something instead of replacing
// it, so a default held in a property initializer would silently reach every client.
public class ClientInfoBindingTests
{
    private static IConfiguration Configuration(Dictionary<string, string?> values)
        => new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    [Fact]
    public void Bind_GrantTypes_ReplacesRatherThanExtends()
    {
        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "batch",
            ["Clients:0:AllowedGrantTypes:0"] = GrantTypes.RefreshToken,
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);
        Assert.NotNull(client.AllowedGrantTypes);
        Assert.Equal([GrantTypes.RefreshToken], client.AllowedGrantTypes);
    }

    [Fact]
    public void Bind_ResponseTypes_ReplacesRatherThanExtends()
    {
        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "hybrid",
            ["Clients:0:AllowedResponseTypes:0:0"] = ResponseTypes.Code,
            ["Clients:0:AllowedResponseTypes:0:1"] = ResponseTypes.IdToken,
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);
        Assert.NotNull(client.AllowedResponseTypes);
        var responseTypes = Assert.Single(client.AllowedResponseTypes);
        Assert.Equal([ResponseTypes.Code, ResponseTypes.IdToken], responseTypes);
    }

    [Fact]
    public void Bind_WithoutGrantOrResponseTypes_KeepsLibraryDefaults()
    {
        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "storefront",
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);
        Assert.Equal([GrantTypes.AuthorizationCode], client.EffectiveGrantTypes);
        var responseTypes = Assert.Single(client.EffectiveResponseTypes);
        Assert.Equal([ResponseTypes.Code], responseTypes);
    }

    // The binder fills a byte array as a collection by index, so a Base64 string binds only via an alias.
    [Fact]
    public void Bind_ClientSecretHash_AcceptsBase64Scalar()
    {
        var hash = new byte[] { 0x2b, 0xb8, 0x0d, 0x53, 0x7b, 0x1d, 0xa3, 0xe3 };

        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "storefront",
            ["Clients:0:ClientSecrets:0:Sha256HashBase64"] = Convert.ToBase64String(hash),
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);
        Assert.NotNull(client.ClientSecrets);
        var secret = Assert.Single(client.ClientSecrets);
        Assert.Equal(hash, secret.Sha256Hash);
    }

    // An empty list allows nothing and switches a client off; read as unstated, it would grant the
    // authorization code grant the client was denied.
    [Fact]
    public void Bind_ExplicitlyEmptyGrantTypes_AllowNothing()
    {
        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "retired",
            ["Clients:0:AllowedGrantTypes"] = "",
            ["Clients:0:AllowedResponseTypes"] = "",
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);
        Assert.NotNull(client.AllowedGrantTypes);
        Assert.Empty(client.AllowedGrantTypes);
        Assert.Empty(client.EffectiveGrantTypes);
        Assert.NotNull(client.AllowedResponseTypes);
        Assert.Empty(client.AllowedResponseTypes);
        Assert.Empty(client.EffectiveResponseTypes);
    }

    [Fact]
    public void EmptyGrantTypes_SetInCode_AllowNothing()
    {
        var client = new ClientInfo("retired") { AllowedGrantTypes = [] };

        Assert.Empty(client.EffectiveGrantTypes);
    }

    // Hexadecimal is what command-line digest tools print; either case is accepted.
    [Fact]
    public void Bind_ClientSecretHash_AcceptsHexScalar()
    {
        var hash = new byte[] { 0x2b, 0xb8, 0x0d, 0x53, 0x7b, 0x1d, 0xa3, 0xe3 };

        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "storefront",
            ["Clients:0:ClientSecrets:0:Sha256HashHex"] = Convert.ToHexString(hash).ToLowerInvariant(),
            ["Clients:0:ClientSecrets:1:Sha512HashHex"] = Convert.ToHexString(hash),
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);
        Assert.NotNull(client.ClientSecrets);
        Assert.Collection(
            client.ClientSecrets,
            fromLowerCase => Assert.Equal(hash, fromLowerCase.Sha256Hash),
            fromUpperCase => Assert.Equal(hash, fromUpperCase.Sha512Hash));
    }

    // The binder reads none of the serializer's attributes, so aliases JSON leaves out still bind.
    [Theory]
    [InlineData(nameof(ClientSecret.Sha256HashBase64))]
    [InlineData(nameof(ClientSecret.Sha512HashBase64))]
    [InlineData(nameof(ClientSecret.Sha256HashHex))]
    [InlineData(nameof(ClientSecret.Sha512HashHex))]
    public void Bind_EachClientSecretAlias_SetsItsHash(string alias)
    {
        var hash = new byte[] { 0x2b, 0xb8, 0x0d, 0x53, 0x7b, 0x1d, 0xa3, 0xe3 };
        var notation = alias switch
        {
            nameof(ClientSecret.Sha256HashBase64) or nameof(ClientSecret.Sha512HashBase64)
                => Convert.ToBase64String(hash),
            nameof(ClientSecret.Sha256HashHex) or nameof(ClientSecret.Sha512HashHex)
                => Convert.ToHexString(hash),
            _ => throw new ArgumentOutOfRangeException(nameof(alias), alias, null),
        };

        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["Clients:0:ClientId"] = "storefront",
            [$"Clients:0:ClientSecrets:0:{alias}"] = notation,
        });

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var secret = Assert.Single(Assert.Single(clients).ClientSecrets ?? []);
        var bound = alias switch
        {
            nameof(ClientSecret.Sha256HashBase64) or nameof(ClientSecret.Sha256HashHex) => secret.Sha256Hash,
            nameof(ClientSecret.Sha512HashBase64) or nameof(ClientSecret.Sha512HashHex) => secret.Sha512Hash,
            _ => throw new ArgumentOutOfRangeException(nameof(alias), alias, null),
        };
        Assert.Equal(hash, bound);
    }

    [Fact]
    public void SecretHashNotations_AgreeWithEachOther()
    {
        var hash = new byte[] { 0x2b, 0xb8, 0x0d, 0x53 };

        var secret = new ClientSecret { Sha256HashBase64 = Convert.ToBase64String(hash) };

        Assert.Equal(hash, secret.Sha256Hash);
        Assert.Equal(Convert.ToHexString(hash), secret.Sha256HashHex);
    }

    [Fact]
    public void ConstructedInCode_KeepsTheDefaultsItAlwaysHad()
    {
        var client = new ClientInfo("storefront");

        Assert.Equal("storefront", client.ClientId);
        Assert.Equal([GrantTypes.AuthorizationCode], client.EffectiveGrantTypes);
    }
}
