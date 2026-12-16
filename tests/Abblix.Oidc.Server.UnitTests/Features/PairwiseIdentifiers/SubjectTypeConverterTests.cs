// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.PairwiseIdentifiers;

public class SubjectTypeConverterTests
{
    private const string Subject = "user_123";

    private static readonly string TestSalt = Convert.ToBase64String(new byte[32]);

    private static SubjectTypeConverter CreateConverter() => new(new PairwiseSubjectSettings { Salt = TestSalt });

    private static readonly string VectorSalt = Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());

    private const string VectorSubject = "alice";

    private static ClientInfo VectorClient => CreatePairwiseClient("client", redirectUris: [new Uri("https://app.example.com/cb")]);

    private static SubjectTypeConverter BoundFromConfiguration(string? hashAlgorithm)
    {
        const string section = nameof(TenantDefinition.PairwiseSubject);
        var values = new Dictionary<string, string?>
        {
            [ConfigurationPath.Combine(section, nameof(PairwiseSubjectSettings.Salt))] = VectorSalt,
        };
        if (hashAlgorithm is not null)
            values[ConfigurationPath.Combine(section, nameof(PairwiseSubjectSettings.HashAlgorithm))] = hashAlgorithm;

        var settings = new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build()
            .GetSection(section)
            .Get<PairwiseSubjectSettings>();

        return new SubjectTypeConverter(settings);
    }

    private static SubjectTypeConverter SetInCode(string? hashAlgorithm)
        => new(hashAlgorithm is null
            ? new PairwiseSubjectSettings { Salt = VectorSalt }
            : new PairwiseSubjectSettings { Salt = VectorSalt, HashAlgorithm = hashAlgorithm });

    // Frozen: a change to the default or to the hash a name selects would give every end user new identifiers
    [Theory]
    [InlineData(null, "QXh7x0xurArveU6Wqy0OVA")]
    [InlineData(nameof(HashAlgorithmName.SHA256), "QXh7x0xurArveU6Wqy0OVA")]
    [InlineData(nameof(HashAlgorithmName.SHA384), "cKQVG1mZuusj63PuBfj9eg")]
    [InlineData(nameof(HashAlgorithmName.SHA512), "WvAf6Y-mPrzJi1-0d4Y0mA")]
    public void Convert_HashAlgorithm_GivesTheFrozenPseudonym(string? hashAlgorithm, string pseudonym)
    {
        Assert.Equal(pseudonym, BoundFromConfiguration(hashAlgorithm).Convert(VectorSubject, VectorClient));
        Assert.Equal(pseudonym, SetInCode(hashAlgorithm).Convert(VectorSubject, VectorClient));
    }

    // The converter is public, so settings that never passed the startup check reach it
    [Fact]
    public void Constructor_HashAlgorithmTheSealCannotUse_IsRefused()
    {
        var refusal = Assert.Throws<ArgumentException>(
            () => new SubjectTypeConverter(new PairwiseSubjectSettings
            {
                Salt = TestSalt,
                HashAlgorithm = nameof(HashAlgorithmName.MD5),
            }));

        Assert.Equal("settings", refusal.ParamName);
    }

    // Reading a nameless value as the default would let a later change of default move every pairwise identifier
    [Theory]
    [InlineData("\"\"")]
    [InlineData("\"   \"")]
    [InlineData("null")]
    public void Constructor_HashAlgorithmWithoutAName_IsRefused(string hashAlgorithm)
    {
        var json = $$"""{"{{nameof(PairwiseSubjectSettings.Salt)}}": "{{VectorSalt}}", "{{nameof(PairwiseSubjectSettings.HashAlgorithm)}}": {{hashAlgorithm}}}""";
        var settings = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build()
            .Get<PairwiseSubjectSettings>();

        var refusal = Assert.Throws<ArgumentException>(() => new SubjectTypeConverter(settings));

        Assert.Equal("settings", refusal.ParamName);
    }

    [Theory]
    [InlineData("AAECAwQFBgcICQoLDA0ODw==")]
    [InlineData("not base64!")]
    [InlineData("   ")]
    [InlineData(null)]
    public void Constructor_SaltTheSealCannotUse_IsRefused(string? salt)
    {
        var refusal = Assert.Throws<ArgumentException>(
            () => new SubjectTypeConverter(new PairwiseSubjectSettings { Salt = salt! }));

        Assert.Equal("settings", refusal.ParamName);
        Assert.StartsWith(PairwiseSubjectSettings.SaltRefusal(salt)!, refusal.Message, StringComparison.Ordinal);
    }

    private static ClientInfo CreatePairwiseClient(
        string clientId,
        string? sectorIdentifier = null,
        Uri[]? redirectUris = null,
        string? deliveryMode = null,
        Uri? notificationEndpoint = null,
        Uri? jwksUri = null) => new(clientId)
    {
        SubjectType = SubjectTypes.Pairwise,
        SectorIdentifier = sectorIdentifier,
        RedirectUris = redirectUris ?? [],
        BackChannelTokenDeliveryMode = deliveryMode,
        BackChannelClientNotificationEndpoint = notificationEndpoint,
        JwksUri = jwksUri,
    };

    // OIDC Core section 8.1: without a sector identifier the sector is the host of the registered redirect_uri
    [Fact]
    public void Convert_NoSectorIdentifier_DerivesSectorFromRedirectUriHost()
    {
        var converter = CreateConverter();
        var clientA = CreatePairwiseClient("client-a", redirectUris: [new Uri("https://app.example.com/cb1")]);
        var clientB = CreatePairwiseClient("client-b", redirectUris: [new Uri("https://app.example.com/cb2")]);

        Assert.Equal(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    [Fact]
    public void Convert_ExplicitSectorIdentifier_OverridesRedirectUriHost()
    {
        var converter = CreateConverter();
        var withSector = CreatePairwiseClient(
            "client-a", sectorIdentifier: "sector.example.com",
            redirectUris: [new Uri("https://app.example.com/cb")]);
        var hostDerived = CreatePairwiseClient(
            "client-b", redirectUris: [new Uri("https://app.example.com/cb")]);

        Assert.NotEqual(converter.Convert(Subject, withSector), converter.Convert(Subject, hostDerived));
    }

    // A custom-scheme redirect URI (RFC 8252 section 7.1) has no meaningful host, and using one would merge
    // unrelated clients into one sector
    [Theory]
    [InlineData("com.example.one:/oauth2redirect", "com.example.two:/oauth2redirect")]
    [InlineData("app-one://callback", "app-two://callback")]
    public void Convert_CustomSchemeRedirectUri_FallsBackToClientId(string redirectUriA, string redirectUriB)
    {
        var converter = CreateConverter();
        var clientA = CreatePairwiseClient("client-a", redirectUris: [new Uri(redirectUriA)]);
        var clientB = CreatePairwiseClient("client-b", redirectUris: [new Uri(redirectUriB)]);

        Assert.NotEqual(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    [Fact]
    public void Convert_DifferentSectors_ProduceDifferentSubjects()
    {
        var converter = CreateConverter();
        var sectorOne = CreatePairwiseClient("client-a", redirectUris: [new Uri("https://one.example.com/cb")]);
        var sectorTwo = CreatePairwiseClient("client-b", redirectUris: [new Uri("https://two.example.com/cb")]);

        Assert.NotEqual(converter.Convert(Subject, sectorOne), converter.Convert(Subject, sectorTwo));
    }

    [Fact]
    public void Convert_SameSubjectAndClient_IsDeterministic()
    {
        var converter = CreateConverter();
        var client = CreatePairwiseClient("client-a", redirectUris: [new Uri("https://app.example.com/cb")]);

        Assert.Equal(converter.Convert(Subject, client), converter.Convert(Subject, client));
    }

    [Fact]
    public void Recover_AfterConvert_ReturnsOriginalSubject()
    {
        var converter = CreateConverter();
        var client = CreatePairwiseClient("client-a", redirectUris: [new Uri("https://app.example.com/cb")]);

        var pairwise = converter.Convert(Subject, client);

        Assert.NotEqual(Subject, pairwise);
        Assert.Equal(Subject, converter.ConvertBack(pairwise, client));
    }

    [Fact]
    public void Convert_SameExplicitSectorIdentifier_DifferentClients_ProduceSameSubject()
    {
        var converter = CreateConverter();
        var clientA = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");
        var clientB = CreatePairwiseClient("client-b", sectorIdentifier: "sector.example.com");

        Assert.Equal(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    [Fact]
    public void Convert_DifferentExplicitSectorIdentifiers_ProduceDifferentSubjects()
    {
        var converter = CreateConverter();
        var clientA = CreatePairwiseClient("client-a", sectorIdentifier: "one.example.com");
        var clientB = CreatePairwiseClient("client-b", sectorIdentifier: "two.example.com");

        Assert.NotEqual(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    [Fact]
    public void Recover_UnderDifferentSector_ReturnsNull()
    {
        var converter = CreateConverter();
        var sealingClient = CreatePairwiseClient("client-a", sectorIdentifier: "one.example.com");
        var otherSectorClient = CreatePairwiseClient("client-b", sectorIdentifier: "two.example.com");

        var pairwise = converter.Convert(Subject, sealingClient);

        Assert.Null(converter.ConvertBack(pairwise, otherSectorClient));
    }

    [Fact]
    public void Convert_PublicClient_ReturnsSubjectUnchanged()
    {
        var converter = CreateConverter();
        var client = new ClientInfo("client-pub") { SubjectType = SubjectTypes.Public };

        Assert.Equal(Subject, converter.Convert(Subject, client));
    }

    [Fact]
    public void Recover_PublicClient_ReturnsSubjectUnchanged()
    {
        var converter = CreateConverter();
        var client = new ClientInfo("client-pub") { SubjectType = SubjectTypes.Public };

        Assert.Equal(Subject, converter.ConvertBack(Subject, client));
    }

    [Fact]
    public void Convert_DifferentSubjects_SameSector_ProduceDifferentSubjects()
    {
        var converter = CreateConverter();
        var client = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");

        Assert.NotEqual(converter.Convert("user-one", client), converter.Convert("user-two", client));
    }

    [Fact]
    public void Convert_PairwiseWithoutSettings_Throws()
    {
        var converter = new SubjectTypeConverter();
        var client = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");

        Assert.Throws<InvalidOperationException>(() => converter.Convert(Subject, client));
    }

    [Fact]
    public void Recover_PairwiseWithoutSettings_Throws()
    {
        var configured = CreateConverter();
        var unconfigured = new SubjectTypeConverter();
        var client = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");
        var pairwise = configured.Convert(Subject, client);

        Assert.Throws<InvalidOperationException>(() => unconfigured.ConvertBack(pairwise, client));
    }

    [Fact]
    public void ConvertAndRecover_AreStableAcrossInstances_WithSameSalt()
    {
        var instanceA = CreateConverter();
        var instanceB = CreateConverter();
        var client = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");

        var sealedByA = instanceA.Convert(Subject, client);

        Assert.Equal(sealedByA, instanceB.Convert(Subject, client));
        Assert.Equal(Subject, instanceB.ConvertBack(sealedByA, client));
    }

    [Fact]
    public void Recover_MalformedPseudonym_ReturnsNull()
    {
        var converter = CreateConverter();
        var client = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");

        Assert.Null(converter.ConvertBack("not valid base64url!!", client));
    }

    // Frozen: each is an identifier an end user already holds, which a change to how the sector is taken would move
    public static TheoryData<string, ClientInfo> SectorsOfStoredAndDeclaredClients => new()
    {
        { "ZqkqAeoFHC7RNlUZAs4gHg", CreatePairwiseClient("web", redirectUris: [new Uri("https://app.example.com/cb")]) },
        { "o_cBNuPK5SY5A-WQi25lFg", CreatePairwiseClient("declared-without-uris") },
        { "gUcj2z09-XBkAj3O-Z-dkw", CreatePairwiseClient("stored", sectorIdentifier: "sector.example.com", redirectUris: [new Uri("https://app.example.com/cb")]) },
        { "o_OMQahtzoVrkv8yORgJ4A", CreatePairwiseClient("poll", deliveryMode: BackchannelTokenDeliveryModes.Poll, jwksUri: new Uri("https://keys.example.com/jwks")) },
        { "teqppiLdHC5l34G_5A9jRw", CreatePairwiseClient("push", deliveryMode: BackchannelTokenDeliveryModes.Push, notificationEndpoint: new Uri("https://push.example.com/notify")) },
        { "ttK0LDfJLognVHDg0OsBdA", CreatePairwiseClient("native", redirectUris: [new Uri("com.example.app:/oauth2redirect")]) },
    };

    [Theory]
    [MemberData(nameof(SectorsOfStoredAndDeclaredClients))]
    public void Convert_StoredAndDeclaredClients_GivesTheFrozenIdentifier(string identifier, ClientInfo client)
    {
        Assert.Equal(identifier, CreateConverter().Convert(VectorSubject, client));
    }

    [Fact]
    public void Convert_NoSectorIdentifierNoRedirectUris_FallsBackToClientId()
    {
        var converter = CreateConverter();
        var clientA = CreatePairwiseClient("client-a");
        var clientB = CreatePairwiseClient("client-b");

        Assert.NotEqual(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    // AES key wrap: 16 wrapped bytes for a subject up to one 8-byte semiblock, then 8 more per further semiblock
    [Theory]
    [InlineData(1, 22)]
    [InlineData(8, 22)]
    [InlineData(9, 32)]
    [InlineData(16, 32)]
    [InlineData(17, 43)]
    [InlineData(36, 64)]
    public void Convert_PairwiseIdentifierLength_IsBoundedBySubjectLength(int subjectByteLength, int expectedLength)
    {
        var converter = CreateConverter();
        var client = CreatePairwiseClient("client-a", sectorIdentifier: "sector.example.com");
        // ASCII, one byte per character
        var subject = new string('a', subjectByteLength);

        var pairwise = converter.Convert(subject, client);

        Assert.Equal(expectedLength, pairwise.Length);
    }

    // CIBA Core 1.0 section 4: jwks_uri stands in for the redirect URI in poll and ping, the notification endpoint
    // in push
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Push)]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    public void Convert_BackchannelClientsOfOneSector_DeriveTheSameSubject(string deliveryMode)
    {
        var converter = CreateConverter();
        var isPush = deliveryMode == BackchannelTokenDeliveryModes.Push;

        ClientInfo Client(string clientId, string path) => CreatePairwiseClient(
            clientId,
            deliveryMode: deliveryMode,
            notificationEndpoint: isPush ? new Uri($"https://one.example.com/{path}") : null,
            jwksUri: isPush ? null : new Uri($"https://one.example.com/{path}"));

        Assert.Equal(
            converter.Convert(Subject, Client("client-a", "a")),
            converter.Convert(Subject, Client("client-b", "b")));
    }

    [Fact]
    public void Convert_PingClient_TakesTheSectorFromTheJwksUriNotTheNotificationEndpoint()
    {
        var converter = CreateConverter();

        var clientA = CreatePairwiseClient(
            "client-a",
            deliveryMode: BackchannelTokenDeliveryModes.Ping,
            notificationEndpoint: new Uri("https://notify-a.example.com/cb"),
            jwksUri: new Uri("https://keys.example.com/a.jwks"));

        var clientB = CreatePairwiseClient(
            "client-b",
            deliveryMode: BackchannelTokenDeliveryModes.Ping,
            notificationEndpoint: new Uri("https://notify-b.example.com/cb"),
            jwksUri: new Uri("https://keys.example.com/b.jwks"));

        Assert.Equal(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    // The sector is the seal's associated data, so a client whose sector moves loses every identifier issued before
    [Fact]
    public void Convert_BackchannelClientWithARedirectUri_KeepsTheRedirectUriSector()
    {
        var converter = CreateConverter();

        var backchannel = CreatePairwiseClient(
            "client-a",
            redirectUris: [new Uri("https://app.example.com/cb")],
            deliveryMode: BackchannelTokenDeliveryModes.Push,
            notificationEndpoint: new Uri("https://notify.example.com/cb"));

        var plain = CreatePairwiseClient("client-b", redirectUris: [new Uri("https://app.example.com/cb")]);

        Assert.Equal(converter.Convert(Subject, backchannel), converter.Convert(Subject, plain));
    }

    [Fact]
    public void Convert_NoDeliveryMode_StillFallsBackToTheClientId()
    {
        var converter = CreateConverter();
        var jwksUri = new Uri("https://keys.example.com/jwks");

        var clientA = CreatePairwiseClient("client-a", jwksUri: jwksUri);
        var clientB = CreatePairwiseClient("client-b", jwksUri: jwksUri);

        Assert.NotEqual(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    // A custom-scheme redirect URI fails the http(s) filter and must not fall through to the key URI's host
    [Fact]
    public void Convert_NativeClientsSharingAJwksHost_StayInSeparateSectors()
    {
        var converter = CreateConverter();

        var clientA = CreatePairwiseClient(
            "client-a",
            redirectUris: [new Uri("com.example.one:/oauth2redirect")],
            deliveryMode: BackchannelTokenDeliveryModes.Poll,
            jwksUri: new Uri("https://keys.example.com/a.jwks"));

        var clientB = CreatePairwiseClient(
            "client-b",
            redirectUris: [new Uri("app-two://callback")],
            deliveryMode: BackchannelTokenDeliveryModes.Poll,
            jwksUri: new Uri("https://keys.example.com/b.jwks"));

        Assert.NotEqual(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    // A URI such as com.example.one:/keys is absolute with an empty Host, not null, which would be one shared sector
    [Fact]
    public void Convert_BackchannelClientsWithNonWebKeyUris_StayInSeparateSectors()
    {
        var converter = CreateConverter();

        var clientA = CreatePairwiseClient(
            "client-a",
            deliveryMode: BackchannelTokenDeliveryModes.Poll,
            jwksUri: new Uri("com.example.one:/keys"));

        var clientB = CreatePairwiseClient(
            "client-b",
            deliveryMode: BackchannelTokenDeliveryModes.Poll,
            jwksUri: new Uri("com.example.two:/keys"));

        Assert.NotEqual(converter.Convert(Subject, clientA), converter.Convert(Subject, clientB));
    }

    [Fact]
    public void Convert_ClientWithARelativeRedirectUri_FallsBackRatherThanFaulting()
    {
        var converter = CreateConverter();

        var client = CreatePairwiseClient("client-a", redirectUris: [new Uri("/cb", UriKind.Relative)]);
        var withNoRedirectUri = CreatePairwiseClient("client-a");

        Assert.Equal(converter.Convert(Subject, withNoRedirectUri), converter.Convert(Subject, client));
    }

    // Uri.Host throws on a relative URI, and a client written into configuration never meets the registration check
    [Fact]
    public void Convert_BackchannelClientWithARelativeKeyUri_FallsBackRatherThanFaulting()
    {
        var converter = CreateConverter();

        var client = CreatePairwiseClient(
            "client-a",
            deliveryMode: BackchannelTokenDeliveryModes.Poll,
            jwksUri: new Uri("/jwks", UriKind.Relative));

        var withNoKeyUri = CreatePairwiseClient("client-a");

        Assert.Equal(converter.Convert(Subject, withNoKeyUri), converter.Convert(Subject, client));
    }
}
