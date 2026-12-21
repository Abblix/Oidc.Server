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
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class ServiceTokenEncryptionKeysCheckTests
{
    private static List<TenantRefusal> Check(
        OidcOptions options,
        JsonWebKey[]? encryptionKeys = null,
        IKeyCustodian? custodian = null)
        => new ServiceTokenEncryptionKeysCheck(custodian).Check(
            [
                new TenantDefinition
                {
                    Id = "acme",
                    Issuer = new Uri("https://auth.example.com"),
                    EncryptionKeys = encryptionKeys ?? [],
                },
            ],
            options).ToList();

    // Left to run, issuance would produce a token without the confidentiality the configuration
    // promises.
    [Fact]
    public void Check_EncryptRequiredWithoutAnyKey_Refuses()
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Encrypt = true;

        var refusal = Assert.Single(Check(options));

        Assert.Equal("acme", Assert.Single(refusal.TenantIds));
        Assert.Contains("AccessToken.Encrypt is true", refusal.Message);
    }

    [Fact]
    public void Check_EncryptRequiredWithDeclaredKey_Passes()
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Encrypt = true;

        Assert.Empty(Check(options, encryptionKeys: [new RsaJsonWebKey { KeyId = "enc-key" }]));
    }

    // With a custodian the keys live outside the tenant's settings, so empty EncryptionKeys says
    // nothing about whether a key exists.
    [Fact]
    public void Check_EncryptRequiredWithCustodian_Passes()
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Encrypt = true;

        Assert.Empty(Check(options, custodian: new Mock<IKeyCustodian>(MockBehavior.Strict).Object));
    }

    // The setting is nullable so "did not object" differs from "asked to encrypt"; unstated is the
    // default.
    [Fact]
    public void Check_EncryptUnstatedWithoutAnyKey_Passes()
    {
        var options = new OidcOptions();

        Assert.Null(options.ServiceTokens.AccessToken.Encrypt);
        Assert.Empty(Check(options));
    }
}
