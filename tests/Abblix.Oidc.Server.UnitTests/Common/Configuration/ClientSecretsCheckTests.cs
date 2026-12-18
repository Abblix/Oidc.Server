// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class ClientSecretsCheckTests
{
    private readonly ClientSecretsCheck _check = new();

    private static byte[] Sha256Sized() => new byte[256 / 8];

    private static TenantDefinition TenantWith(params ClientInfo[] clients) => new()
    {
        Id = "acme",
        Issuer = new Uri("https://auth.example.com"),
        Clients = clients,
    };

    private List<TenantRefusal> RefusalsOf(params ClientInfo[] clients)
        => _check.Check([TenantWith(clients)], new OidcOptions()).ToList();

    [Fact]
    public void Check_SecretAuthenticationWithoutSecrets_Refuses()
    {
        var refusals = RefusalsOf(
            new ClientInfo("storefront") { TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost });

        var refusal = Assert.Single(refusals);
        Assert.Equal("acme", Assert.Single(refusal.TenantIds));
        Assert.Contains("storefront", refusal.Message);
    }

    [Fact]
    public void Check_PublicClientWithoutSecrets_Passes()
    {
        var refusals = RefusalsOf(
            new ClientInfo("mobile") { TokenEndpointAuthMethod = ClientAuthenticationMethods.None });

        Assert.Empty(refusals);
    }

    // A digest in the wrong notation decodes without complaint to the wrong length.
    [Fact]
    public void Check_HashOfWrongLength_Refuses()
    {
        var refusals = RefusalsOf(
            new ClientInfo("storefront")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                ClientSecrets = [new ClientSecret { Sha256Hash = new byte[20] }],
            });

        Assert.Contains(refusals, refusal => refusal.Message.Contains("20 bytes"));
    }

    // The control for Check_SecretAuthenticationWithoutSecrets_Refuses and Check_HashOfWrongLength_Refuses.
    [Fact]
    public void Check_WellFormedSecret_Passes()
    {
        var refusals = RefusalsOf(
            new ClientInfo("storefront")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                ClientSecrets = [new ClientSecret { Sha256Hash = Sha256Sized() }],
            });

        Assert.Empty(refusals);
    }

    [Fact]
    public void Check_ClientWhoseHashTheBinderCouldNotRead_Refuses()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Clients:0:ClientId"] = "storefront",
                ["Clients:0:TokenEndpointAuthMethod"] = ClientAuthenticationMethods.ClientSecretPost,
                // A digest copied with the spaces a spreadsheet adds and a digest tool does not print.
                ["Clients:0:ClientSecrets:0:Sha256HashHex"] = "5e88 4898 da28 0471",
            })
            .Build();

        var clients = configuration.GetSection("Clients").Get<ClientInfo[]>();

        Assert.NotNull(clients);
        var client = Assert.Single(clients);

        // The binder builds the collection and then drops the element whose binding threw, so the
        // client arrives with an empty secret list rather than with a bad secret or an error.
        Assert.NotNull(client.ClientSecrets);
        Assert.Empty(client.ClientSecrets);

        var refusals = RefusalsOf(clients);

        Assert.Contains(refusals, refusal => refusal.Message.Contains("Base64 or hexadecimal"));
    }

    // client_secret_jwt uses the raw secret as the HMAC key, which a hash cannot recover.
    [Fact]
    public void Check_ClientSecretJwtWithHashOnlySecrets_Refuses()
    {
        var refusals = RefusalsOf(
            new ClientInfo("storefront")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
                ClientSecrets = [new ClientSecret { Sha256Hash = Sha256Sized() }],
            });

        Assert.Contains(refusals, refusal => refusal.Message.Contains("HMAC"));
    }

    // The control for Check_ClientSecretJwtWithHashOnlySecrets_Refuses.
    [Fact]
    public void Check_ClientSecretJwtWithRawValue_Passes()
    {
        var refusals = RefusalsOf(
            new ClientInfo("storefront")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
                ClientSecrets = [new ClientSecret { Value = new string('s', 32) }],
            });

        Assert.Empty(refusals);
    }

    // client_secret_basic and client_secret_post compare against a stored hash, never the raw value.
    [Fact]
    public void Check_HashComparedMethodWithRawValueOnlySecret_Refuses()
    {
        var refusals = RefusalsOf(
            new ClientInfo("storefront")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
                ClientSecrets = [new ClientSecret { Value = new string('s', 32) }],
            });

        Assert.Contains(refusals, refusal => refusal.Message.Contains(nameof(ClientSecret.Sha256HashBase64)));
    }
}
