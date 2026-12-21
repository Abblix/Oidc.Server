// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Xunit;
using Metadata = Abblix.Oidc.Server.Features.PairwiseIdentifiers.PairwiseSectors.Metadata;

namespace Abblix.Oidc.Server.UnitTests.Features.PairwiseIdentifiers;

// A pairwise identifier is released only through a URI within the client's sector, or to a key the client publishes
// within it
public class PairwiseSectorsTests
{
    private const string Sector = "app.a.example";

    private static readonly Uri SectorRedirect = new("https://app.a.example/cb");
    private static readonly Uri SectorKeys = new("https://app.a.example/keys");

    private static Metadata Of(
        string[] grantTypes,
        string authMethod = ClientAuthenticationMethods.ClientSecretBasic,
        Uri[]? redirectUris = null,
        string? deliveryMode = null,
        Uri? notificationEndpoint = null,
        Uri? jwksUri = null,
        bool inlineKeys = false,
        Uri? logoutUri = null,
        bool sectorDocument = false) => new(
        SubjectTypes.Pairwise,
        grantTypes,
        redirectUris ?? [],
        deliveryMode,
        notificationEndpoint,
        jwksUri,
        inlineKeys,
        authMethod,
        logoutUri,
        sectorDocument);

    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.Implicit)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.ClientCredentials)]
    public void WhyKeyUnproven_AGrantThatRedirectsOrNamesNoEndUser_AsksForNoKey(string grantType)
        => Assert.Null(PairwiseSectors.WhyKeyUnproven(Of([grantType])));

    [Theory]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    [InlineData(GrantTypes.TokenExchange)]
    [InlineData("urn:example:grant-type:host-defined")]
    public void WhyKeyUnproven_AnyOtherGrant_AsksForAKey(string grantType)
        => Assert.NotNull(PairwiseSectors.WhyKeyUnproven(Of([grantType])));

    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll, true)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, true)]
    [InlineData(BackchannelTokenDeliveryModes.Push, false)]
    [InlineData(null, true)]
    public void WhyKeyUnproven_Ciba_AsksForAKeyUnlessItPushesToAnEndpoint(string? mode, bool asksForAKey)
        => Assert.Equal(asksForAKey, PairwiseSectors.WhyKeyUnproven(Of([GrantTypes.Ciba], deliveryMode: mode)) != null);

    [Theory]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "https://app.a.example/keys", false, true)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, "https://app.a.example/keys", false, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, "https://app.a.example/keys", false, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, "https://app.a.example/keys", false, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, "https://app.a.example/keys", false, false)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, "https://app.a.example/keys", false, false)]
    [InlineData(ClientAuthenticationMethods.None, "https://app.a.example/keys", false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, null, false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "http://app.a.example/keys", false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "keys", false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "https://app.a.example/keys", true, false)]
    public void WhyKeyUnproven_ProvenOnlyByAPublishedKeyOfAKeyAuthenticatedClient(
        string authMethod, string? jwksUri, bool inlineKeys, bool proven)
    {
        var uri = jwksUri is null ? null : new Uri(jwksUri, UriKind.RelativeOrAbsolute);

        var why = PairwiseSectors.WhyKeyUnproven(
            Of([GrantTypes.DeviceAuthorization], authMethod, jwksUri: uri, inlineKeys: inlineKeys));

        Assert.Equal(proven, why is null);
    }

    [Fact]
    public void WhyKeyUnproven_AClientOfAPublicSubjectType_IsNotAsked()
        => Assert.Null(PairwiseSectors.WhyKeyUnproven(
            Of([GrantTypes.DeviceAuthorization]) with { SubjectType = SubjectTypes.Public }));

    [Fact]
    public void DocumentedUris_RedirectUrisAndTheDeliveryModeUri_TogetherNotInsteadOfEachOther()
    {
        var notification = new Uri("https://push.a.example/notify");

        Assert.Equal(
            [SectorRedirect, SectorKeys],
            PairwiseSectors.DocumentedUris(
                Of([GrantTypes.Ciba], redirectUris: [SectorRedirect],
                    deliveryMode: BackchannelTokenDeliveryModes.Poll, jwksUri: SectorKeys)));

        Assert.Equal(
            [SectorRedirect, notification],
            PairwiseSectors.DocumentedUris(
                Of([GrantTypes.Ciba], redirectUris: [SectorRedirect],
                    deliveryMode: BackchannelTokenDeliveryModes.Push, notificationEndpoint: notification,
                    jwksUri: SectorKeys)));

        Assert.Equal(
            [SectorRedirect],
            PairwiseSectors.DocumentedUris(Of([GrantTypes.AuthorizationCode], redirectUris: [SectorRedirect], jwksUri: SectorKeys)));
    }

    [Theory]
    [InlineData("https://app.a.example/keys", false)]
    [InlineData("https://keys.a.example/keys", true)]
    [InlineData("https://app.b.example/keys", true)]
    [InlineData("http://app.a.example/keys", true)]
    public void WhyOutside_TheJwksUriOfAKeyGrant_IsOnAHostOfTheSector(string jwksUri, bool outside)
        => Assert.Equal(outside, PairwiseSectors.WhyOutside(
            Of([GrantTypes.DeviceAuthorization], ClientAuthenticationMethods.PrivateKeyJwt, jwksUri: new Uri(jwksUri)),
            Sector) != null);

    // The redirect URIs of a client are within its sector, whichever host a sector identifier document names
    [Fact]
    public void WhyOutside_TheJwksUri_MayBeOnAHostOfARedirectUri()
        => Assert.Null(PairwiseSectors.WhyOutside(
            Of([GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization], ClientAuthenticationMethods.PrivateKeyJwt,
                redirectUris: [new Uri("https://other.a.example/cb")], jwksUri: new Uri("https://other.a.example/keys")),
            Sector));

    // A sector identifier document vouches for the URI of the delivery mode, and for nothing else
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void WhyOutside_TheDeliveryModeUri_IsWithinOnlyWhenADocumentVouchesForIt(bool sectorDocument, bool outside)
        => Assert.Equal(outside, PairwiseSectors.WhyOutside(
            Of([GrantTypes.Ciba], ClientAuthenticationMethods.PrivateKeyJwt,
                deliveryMode: BackchannelTokenDeliveryModes.Poll, jwksUri: new Uri("https://keys.b.example/keys"),
                sectorDocument: sectorDocument),
            Sector) != null);

    [Theory]
    [InlineData("https://push.a.example/notify", true)]
    [InlineData("https://app.a.example/notify", false)]
    public void WhyOutside_ThePushEndpoint_IsOnAHostOfTheSector(string endpoint, bool outside)
        => Assert.Equal(outside, PairwiseSectors.WhyOutside(
            Of([GrantTypes.Ciba], deliveryMode: BackchannelTokenDeliveryModes.Push, notificationEndpoint: new Uri(endpoint)),
            Sector) != null);

    [Theory]
    [InlineData("https://app.a.example/logout", false)]
    [InlineData("https://other.example/logout", true)]
    [InlineData("http://app.a.example/logout", false)]
    [InlineData("http://other.example/logout", true)]
    public void WhyOutside_TheBackchannelLogoutUri_IsOnAHostOfTheSector(string logoutUri, bool outside)
        => Assert.Equal(outside, PairwiseSectors.WhyOutside(
            Of([GrantTypes.AuthorizationCode], logoutUri: new Uri(logoutUri)), Sector) != null);

    private static ClientInfo Stored(
        string[] grantTypes,
        string authMethod = ClientAuthenticationMethods.ClientSecretBasic,
        string? sector = Sector,
        Uri? jwksUri = null,
        Uri? logoutUri = null,
        Uri[]? redirectUris = null) => new("stored")
    {
        SubjectType = SubjectTypes.Pairwise,
        AllowedGrantTypes = grantTypes,
        TokenEndpointAuthMethod = authMethod,
        SectorIdentifier = sector,
        JwksUri = jwksUri,
        BackChannelLogout = logoutUri is null ? null : new(logoutUri),
        RedirectUris = redirectUris ?? [],
    };

    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.Implicit)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.ClientCredentials)]
    public void Admits_AGrantThatRedirectsOrNamesNoEndUser_AlwaysDoes(string grantType)
        => Assert.True(PairwiseSectors.Admits(Stored([grantType]), grantType));

    [Fact]
    public void Admits_AKeyGrant_NeedsTheKeyProvenWithinTheSector()
    {
        var provenKeys = Stored([GrantTypes.DeviceAuthorization], ClientAuthenticationMethods.PrivateKeyJwt, jwksUri: SectorKeys);
        var secret = Stored([GrantTypes.DeviceAuthorization]);
        var elsewhere = Stored([GrantTypes.DeviceAuthorization], ClientAuthenticationMethods.PrivateKeyJwt,
            jwksUri: new Uri("https://app.b.example/keys"));

        Assert.True(PairwiseSectors.Admits(provenKeys, GrantTypes.DeviceAuthorization));
        Assert.False(PairwiseSectors.Admits(secret, GrantTypes.DeviceAuthorization));
        Assert.False(PairwiseSectors.Admits(elsewhere, GrantTypes.DeviceAuthorization));
    }

    [Fact]
    public void Admits_AKeyGrant_RefusesInlineKeysBesideTheJwksUri()
    {
        var client = Stored([GrantTypes.TokenExchange], ClientAuthenticationMethods.PrivateKeyJwt, jwksUri: SectorKeys);
        client.Jwks = new JsonWebKeySet([JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)]);

        Assert.False(PairwiseSectors.Admits(client, GrantTypes.TokenExchange));
    }

    [Fact]
    public void Admits_APushClient_NeedsItsEndpointWithinTheSector()
    {
        var within = Stored([GrantTypes.Ciba]);
        within.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push;
        within.BackChannelClientNotificationEndpoint = new Uri("https://app.a.example/notify");

        var outside = within with { BackChannelClientNotificationEndpoint = new Uri("https://app.b.example/notify") };

        Assert.True(PairwiseSectors.Admits(within, GrantTypes.Ciba));
        Assert.False(PairwiseSectors.Admits(outside, GrantTypes.Ciba));
    }

    [Theory]
    [InlineData("https://app.a.example/cb", true)]
    [InlineData("http://127.0.0.1:5001/cb", true)]
    [InlineData("https://other.example/cb", false)]
    [InlineData(null, false)]
    public void AdmitsCodeDeliveredTo_NeedsAnURIOfTheClientStillHeld(string? deliveredTo, bool admitted)
        => Assert.Equal(admitted, PairwiseSectors.AdmitsCodeDeliveredTo(
            Stored(
                [GrantTypes.AuthorizationCode],
                redirectUris: [new Uri("https://app.a.example/cb"), new Uri("http://127.0.0.1/cb")]),
            deliveredTo is null ? null : new Uri(deliveredTo)));

    [Fact]
    public void AdmitsCodeDeliveredTo_ADeliveryToAnyURI_IsAdmittedForAClientOfNoSector()
    {
        var publicClient = Stored([GrantTypes.AuthorizationCode]) with { SubjectType = SubjectTypes.Public };
        var ownSector = Stored([GrantTypes.AuthorizationCode], sector: null);

        Assert.True(PairwiseSectors.AdmitsCodeDeliveredTo(publicClient, new Uri("https://other.example/cb")));
        Assert.True(PairwiseSectors.AdmitsCodeDeliveredTo(ownSector, new Uri("https://other.example/cb")));
    }

    [Theory]
    [InlineData("https://app.a.example/notify", true)]
    [InlineData("https://app.a.example/other", false)]
    [InlineData(null, false)]
    public void AdmitsPushDeliveredTo_NeedsTheEndpointTheClientStillHolds(string? takenFor, bool admitted)
    {
        var client = Stored([GrantTypes.Ciba]);
        client.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push;
        client.BackChannelClientNotificationEndpoint = new Uri("https://app.a.example/notify");

        Assert.Equal(admitted, PairwiseSectors.AdmitsPushDeliveredTo(client, takenFor is null ? null : new Uri(takenFor)));
    }

    [Fact]
    public void AdmitsPushDeliveredTo_ADeliveryToAnyEndpoint_IsAdmittedForAClientOfNoSector()
    {
        var ownSector = Stored([GrantTypes.Ciba], sector: null);
        ownSector.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push;

        Assert.True(PairwiseSectors.AdmitsPushDeliveredTo(ownSector, new Uri("https://other.example/notify")));
    }

    [Fact]
    public void Admits_APollClientWithItsKeysOnAnotherHost_NeedsTheSectorDocumentItIsStoredWith()
    {
        var withoutDocument = Stored(
            [GrantTypes.Ciba],
            authMethod: ClientAuthenticationMethods.PrivateKeyJwt,
            jwksUri: new Uri("https://keys.b.example/keys"));
        withoutDocument.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll;

        var withDocument = withoutDocument with { SectorIdentifierUri = new Uri("https://app.a.example/sector.json") };

        Assert.False(PairwiseSectors.Admits(withoutDocument, GrantTypes.Ciba));
        Assert.True(PairwiseSectors.Admits(withDocument, GrantTypes.Ciba));
    }

    // A client whose sector is its own id shares it with nobody, so every way of reaching it is admitted
    [Theory]
    [InlineData(GrantTypes.Ciba)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.TokenExchange)]
    public void Admits_AClientWithTheClientIdAsItsSector_AlwaysDoes(string grantType)
    {
        var client = Stored([grantType], sector: null);

        Assert.True(PairwiseSectors.Of(client).IsClientIdFallback);
        Assert.True(PairwiseSectors.Admits(client, grantType));
        Assert.True(PairwiseSectors.AdmitsLogoutSubject(client with { BackChannelLogout = new(new Uri("https://x.example/logout")) }));
        Assert.True(PairwiseSectors.AdmitsIdentifiersOfOtherClientsTokens(client));
    }

    [Fact]
    public void Admits_AClientWhoseSectorIsItsClientIdBecauseItStoredIt_IsNotTheFallback()
        => Assert.False(PairwiseSectors.Of(Stored([GrantTypes.DeviceAuthorization], sector: "stored")).IsClientIdFallback);

    [Fact]
    public void Admits_APublicClient_AlwaysDoes()
    {
        var client = Stored([GrantTypes.TokenExchange]);
        client.SubjectType = SubjectTypes.Public;

        Assert.True(PairwiseSectors.Admits(client, GrantTypes.TokenExchange));
        Assert.True(PairwiseSectors.AdmitsLogoutSubject(client with { BackChannelLogout = new(new Uri("https://x.example/logout")) }));
        Assert.True(PairwiseSectors.AdmitsIdentifiersOfOtherClientsTokens(client));
    }

    [Theory]
    [InlineData("https://app.a.example/logout", true)]
    [InlineData("https://other.example/logout", false)]
    public void AdmitsLogoutSubject_NeedsTheLogoutUriWithinTheSector(string logoutUri, bool admitted)
        => Assert.Equal(admitted, PairwiseSectors.AdmitsLogoutSubject(
            Stored([GrantTypes.AuthorizationCode], logoutUri: new Uri(logoutUri))));

    [Fact]
    public void AdmitsLogoutSubject_AClientWithNoLogoutUri_Does()
        => Assert.True(PairwiseSectors.AdmitsLogoutSubject(Stored([GrantTypes.AuthorizationCode])));

    [Fact]
    public void AdmitsIdentifiersOfOtherClientsTokens_NeedsTheKeyProvenWithinTheSector_EvenForARedirectClient()
    {
        var redirecting = Stored([GrantTypes.AuthorizationCode], redirectUris: [SectorRedirect]);
        var keyed = Stored(
            [GrantTypes.AuthorizationCode], ClientAuthenticationMethods.PrivateKeyJwt, jwksUri: SectorKeys,
            redirectUris: [SectorRedirect]);

        Assert.False(PairwiseSectors.AdmitsIdentifiersOfOtherClientsTokens(redirecting));
        Assert.True(PairwiseSectors.AdmitsIdentifiersOfOtherClientsTokens(keyed));
    }

    [Fact]
    public void Of_TheSectorOfAStoredClientAndTheHostOfARedirectUri_AreNotTheClientIdFallback()
    {
        Assert.Equal(new PairwiseSectors.Sector(Sector, false), PairwiseSectors.Of(Stored([GrantTypes.AuthorizationCode])));
        Assert.Equal(
            new PairwiseSectors.Sector(Sector, false),
            PairwiseSectors.Of(Stored([GrantTypes.AuthorizationCode], sector: null, redirectUris: [SectorRedirect])));
        Assert.Equal(
            new PairwiseSectors.Sector("stored", true),
            PairwiseSectors.Of(Stored([GrantTypes.AuthorizationCode], sector: null, redirectUris: [new Uri("com.example.app:/cb")])));
    }

    [Fact]
    public void Of_ABackchannelUriDecidesTheSectorOnlyOfAClientWithNoRedirectUri()
    {
        var polling = Stored([GrantTypes.Ciba], sector: null, jwksUri: new Uri("https://keys.example/jwks"));
        polling.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll;

        Assert.Equal(new PairwiseSectors.Sector("keys.example", false), PairwiseSectors.Of(polling));
        Assert.Equal(
            new PairwiseSectors.Sector(Sector, false),
            PairwiseSectors.Of(polling with { RedirectUris = [SectorRedirect] }));
        Assert.Equal(
            "stored",
            PairwiseSectors.Of(polling with { JwksUri = new Uri("com.example.one:/keys") }).Identifier);
    }
}
