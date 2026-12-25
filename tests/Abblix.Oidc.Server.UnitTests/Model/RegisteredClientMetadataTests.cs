// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Model;

// RFC 7591 section 3.2.1 and RFC 7592 section 3: the response returns every value stored. Each member has a value of
// its own, apart from the server default, so a dropped or misread member shows
public class RegisteredClientMetadataTests
{
    // The identifier is assigned by the server, the software statement is kept beside the metadata
    private static readonly string[] NotMetadata =
    [
        ClientRegistrationRequest.Parameters.ClientId,
        ClientRegistrationRequest.Parameters.SoftwareStatement,
    ];

    [Fact]
    public void EveryRequestMember_HasAResponseMemberOfTheSameName()
    {
        var missing = WireNames(typeof(ClientRegistrationRequest))
            .Except(NotMetadata)
            .Except(WireNames(typeof(RegisteredClientMetadata)))
            .ToArray();

        Assert.Empty(missing);
    }

    [Fact]
    public async Task EveryRegisteredValue_ComesBackAsSent()
    {
        var request = FullRequest();
        var sent = JsonSerializer.SerializeToNode(request)!.AsObject();

        var returned = JsonSerializer.SerializeToNode(RegisteredClientMetadata.Of(await RegisteredAsync(request)))!.AsObject();

        var differing = WireNames(typeof(ClientRegistrationRequest))
            .Except(NotMetadata)
            .Where(name => sent[name] is null || !JsonNode.DeepEquals(sent[name], returned[name]))
            .Select(name => $"{name}: sent {sent[name]?.ToJsonString()}, got {returned[name]?.ToJsonString()}")
            .ToArray();

        Assert.Empty(differing);
    }

    // What a client states is returned as stated; the default, code, only beside the grant that redeems it
    [Theory]
    [InlineData(null, null, ResponseTypes.Code)]
    [InlineData(GrantTypes.AuthorizationCode, null, ResponseTypes.Code)]
    [InlineData(GrantTypes.ClientCredentials, null, null)]
    [InlineData(GrantTypes.ClientCredentials, ResponseTypes.Code, ResponseTypes.Code)]
    public void TheDefaultResponseType_ComesWithTheCodeGrant(string? grantType, string? stated, string? expected)
    {
        var client = new ClientInfo("client-1")
        {
            AllowedGrantTypes = grantType is null ? null : [grantType],
            AllowedResponseTypes = stated is null ? null : [[stated]],
        };

        var returned = RegisteredClientMetadata.Of(client).ResponseTypes!;

        Assert.Equal(expected is null ? [] : [expected], returned.SelectMany(combination => combination));
    }

    // The type reads back the JSON it serializes to; the body of the endpoint is ClientRegistrationResponse
    [Fact]
    public async Task ASuccessResponse_IsReadBackAsWritten()
    {
        var written = JsonSerializer.Serialize(new ClientRegistrationSuccessResponse(
            "client-1",
            DateTimeOffset.UnixEpoch,
            "registration-token",
            RegisteredClientMetadata.Of(await RegisteredAsync(FullRequest()))));

        var read = JsonSerializer.Deserialize<ClientRegistrationSuccessResponse>(written);

        Assert.Equal(written, JsonSerializer.Serialize(read));
    }

    // Plain JSON is stored as the none algorithm and returned by leaving the member out
    [Fact]
    public async Task APlainJsonResponse_LeavesItsSigningAlgorithmOut()
    {
        var request = FullRequest() with
        {
            UserInfoSignedResponseAlg = SigningAlgorithms.None,
            IntrospectionSignedResponseAlg = SigningAlgorithms.None,
        };

        var metadata = RegisteredClientMetadata.Of(await RegisteredAsync(request));

        Assert.Null(metadata.UserInfoSignedResponseAlg);
        Assert.Null(metadata.IntrospectionSignedResponseAlg);
    }

    [Fact]
    public async Task NoPkceChoice_ReturnsTheOneApplied()
    {
        var metadata = RegisteredClientMetadata.Of(await RegisteredAsync(FullRequest() with { PkceRequired = null }));

        Assert.True(metadata.PkceRequired);
    }

    [Fact]
    public async Task AClientWithoutACertificate_ReturnsNoCertificateMembers()
    {
        var request = FullRequest() with
        {
            TlsClientAuthSubjectDn = null,
            TlsClientAuthSanDns = null,
            TlsClientAuthSanUri = null,
            TlsClientAuthSanIp = null,
            TlsClientAuthSanEmail = null,
        };

        var metadata = RegisteredClientMetadata.Of(await RegisteredAsync(request));

        Assert.Null(metadata.TlsClientAuthSubjectDn);
        Assert.Null(metadata.TlsClientAuthSanDns);
        Assert.Null(metadata.TlsClientAuthSanUri);
        Assert.Null(metadata.TlsClientAuthSanIp);
        Assert.Null(metadata.TlsClientAuthSanEmail);
    }

    private static string[] WireNames(Type type)
        => type
            .GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(property => property.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name)
            .OfType<string>()
            .ToArray();

    // The client as the update stores it, which maps every member the request carries
    private static async Task<ClientInfo> RegisteredAsync(ClientRegistrationRequest request)
    {
        ClientInfo? stored = null;
        var manager = new Mock<IClientInfoManager>(MockBehavior.Strict);
        manager
            .Setup(m => m.UpdateClientAsync(It.IsAny<ClientInfo>()))
            .Callback((ClientInfo client) => stored = client)
            .Returns(Task.CompletedTask);
        var processor = new UpdateClientRequestProcessor(
            manager.Object,
            Mock.Of<IRegistrationAccessTokenService>(),
            Mock.Of<IRegistrationAccessTokenStore>(),
            Mock.Of<ITokenIdGenerator>(),
            TimeProvider.System);

        await processor.ProcessAsync(new ValidUpdateClientRequest(
            new UpdateClientRequest(new ClientRequest(), request), new ClientInfo("client"), request));

        return stored!;
    }

    private static ClientRegistrationRequest FullRequest() => new()
    {
        RedirectUris = [new Uri("https://client.example.com/callback")],
        PostLogoutRedirectUris = [new Uri("https://client.example.com/signed-out")],
        GrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.Ciba],
        ResponseTypes = [[ResponseTypes.Code]],
        Scope = [Scopes.OpenId, Scopes.Profile],
        ApplicationType = ApplicationTypes.Native,
        Contacts = ["ops@client.example.com"],
        ClientName = "Client",
        ClientUri = new Uri("https://client.example.com/"),
        LogoUri = new Uri("https://client.example.com/logo.png"),
        PolicyUri = new Uri("https://client.example.com/privacy"),
        TermsOfServiceUri = new Uri("https://client.example.com/terms"),
        JwksUri = new Uri("https://client.example.com/jwks"),
        Jwks = new JsonWebKeySet([new RsaJsonWebKey { KeyId = "client-key", Modulus = [1, 2, 3], Exponent = [1, 0, 1] }]),
        SectorIdentifierUri = new Uri("https://sector.example.com/sector.json"),
        SubjectType = SubjectTypes.Pairwise,
        TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
        TokenEndpointAuthSigningAlg = SigningAlgorithms.PS256,
        IdTokenSignedResponseAlg = SigningAlgorithms.ES256,
        IdTokenEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.RsaOaep256,
        IdTokenEncryptedResponseEnc = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
        UserInfoSignedResponseAlg = SigningAlgorithms.ES384,
        UserInfoEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.RsaOaep,
        UserInfoEncryptedResponseEnc = EncryptionAlgorithms.ContentEncryption.Aes128Gcm,
        IntrospectionSignedResponseAlg = SigningAlgorithms.PS384,
        IntrospectionEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.EcdhEs,
        IntrospectionEncryptedResponseEnc = EncryptionAlgorithms.ContentEncryption.Aes192Gcm,
        AuthorizationSignedResponseAlg = SigningAlgorithms.ES512,
        AuthorizationEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW,
        AuthorizationEncryptedResponseEnc = EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
        RequestObjectSigningAlg = SigningAlgorithms.PS512,
        RequestObjectEncryptionAlg = EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW,
        RequestObjectEncryptionEnc = EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512,
        TlsClientAuthSubjectDn = "CN=client",
        TlsClientAuthSanDns = ["client.example.com"],
        TlsClientAuthSanUri = [new Uri("https://san.example.com/")],
        TlsClientAuthSanIp = ["192.0.2.1"],
        TlsClientAuthSanEmail = ["cert@client.example.com"],
        DefaultMaxAge = TimeSpan.FromMinutes(5),
        RequireAuthTime = true,
        DefaultAcrValues = ["urn:example:loa:2"],
        InitiateLoginUri = new Uri("https://client.example.com/login"),
        RequestUris = [new Uri("https://client.example.com/request")],
        // A native client uses PKCE whatever it states (ClientInfo.RequiresPkce), so its read-back is true
        PkceRequired = true,
        OfflineAccessAllowed = false,
        DpopBoundAccessTokens = true,
        RequirePushedAuthorizationRequests = true,
        RequireSignedRequestObject = true,
        TlsClientCertificateBoundAccessTokens = true,
        AuthorizationDetailsTypes = ["payment_initiation"],
        TokenExchangeSubjectTokenTypes = [TokenExchangeTokenTypes.AccessToken],
        TokenExchangeAudiences = ["https://api.example.com"],
        BackChannelLogoutUri = new Uri("https://client.example.com/bc-logout"),
        BackChannelLogoutSessionRequired = false,
        FrontChannelLogoutUri = new Uri("https://client.example.com/fc-logout"),
        FrontChannelLogoutSessionRequired = false,
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba"),
        BackChannelAuthenticationRequestSigningAlg = SigningAlgorithms.RS512,
        BackChannelUserCodeParameter = true,
        SoftwareId = "software",
        SoftwareVersion = "1.0",
    };
}
