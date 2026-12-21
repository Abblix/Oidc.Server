// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientIdMetadataDocuments;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientIdMetadataDocuments;

public class ClientIdMetadataDocumentReaderTests
{
    private const string ClientId = "https://client.example.com/metadata.json";

    private sealed record ReaderOver(ClientIdMetadataDocumentReader Reader, string[] Supported)
    {
        public Abblix.Utils.Result<ClientRegistrationRequest, MetadataDocumentFailure> ReadDocument(string clientId, JsonObject document)
            => Reader.Read(clientId, document, Supported);
    }

    private static ReaderOver CreateReader(
        string[]? authenticationMethods = null,
        string[]? grantTypes = null,
        string[]? responseTypeParts = null,
        string[]? allowedGrantTypes = null,
        Uri[]? allowedDestinations = null,
        string[]? documentGrantTypes = null)
    {
        string[] supported = authenticationMethods ??
        [
            ClientAuthenticationMethods.None,
            ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAuthenticationMethods.ClientSecretBasic,
        ];

        var grants = new Mock<IGrantTypeInformer>();
        grants.Setup(g => g.GrantTypesSupported).Returns(grantTypes ??
        [
            GrantTypes.AuthorizationCode,
            GrantTypes.RefreshToken,
            GrantTypes.ClientCredentials,
            GrantTypes.Password,
            GrantTypes.JwtBearer,
            GrantTypes.DeviceAuthorization,
        ]);

        var builders = Array.ConvertAll(responseTypeParts ?? [ResponseTypes.Code], part =>
        {
            var builder = new Mock<IAuthorizationResponseBuilder>();
            builder.Setup(b => b.ResponseType).Returns(part);
            return builder.Object;
        });

        // Unless a test names them, the host gives new clients what it gives documents, so a test of the document list
        // is not cut by the default list for new clients
        var forDocuments = documentGrantTypes ?? new ClientIdMetadataDocumentOptions().AllowedGrantTypes;
        var options = new OidcOptions
        {
            NewClientOptions = new NewClientOptions { AllowedGrantTypes = allowedGrantTypes ?? forDocuments },
            ClientIdMetadataDocuments = new ClientIdMetadataDocumentOptions { AllowedGrantTypes = forDocuments },
        };
        return new ReaderOver(new ClientIdMetadataDocumentReader(
            [grants.Object],
            builders,
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == options),
            Mock.Of<IOptionsMonitor<SecureHttpFetchOptions>>(monitor => monitor.CurrentValue == new SecureHttpFetchOptions
            {
                AllowedDestinations = allowedDestinations,
            })), supported);
    }

    private static JsonObject Document(string json = "{}")
    {
        var document = JsonNode.Parse(json)!.AsObject();
        document.TryAdd("client_id", ClientId);
        document.TryAdd("redirect_uris", new JsonArray("https://client.example.com/cb"));
        return document;
    }

    private static ClientRegistrationRequest Read(JsonObject document, ReaderOver? reader = null)
    {
        var result = (reader ?? CreateReader()).ReadDocument(ClientId, document);
        Assert.True(result.TryGetSuccess(out var metadata), result.TryGetFailure(out var failure) ? failure.Reason : null);
        return metadata;
    }

    private static void AssertRefused(JsonObject document, ReaderOver? reader = null)
    {
        var result = (reader ?? CreateReader()).ReadDocument(ClientId, document);
        Assert.True(result.TryGetFailure(out var failure), "the document was expected to be refused");
        Assert.False(failure.MayPass);
    }

    // The "Example Metadata Document" of the MCP authorization specification, revision 2026-07-28
    [Fact]
    public void TheMcpExampleDocument_IsReadAsANativePublicClient()
    {
        var document = JsonNode.Parse(
            """
            {
              "client_id": "https://client.example.com/metadata.json",
              "client_name": "Example MCP Client",
              "client_uri": "https://app.example.com",
              "logo_uri": "https://app.example.com/logo.png",
              "redirect_uris": [
                "http://127.0.0.1:3000/callback",
                "http://localhost:3000/callback"
              ],
              "grant_types": ["authorization_code"],
              "response_types": ["code"],
              "token_endpoint_auth_method": "none"
            }
            """)!.AsObject();

        var metadata = Read(document);

        Assert.Equal(ClientId, metadata.ClientId);
        Assert.Equal(ClientAuthenticationMethods.None, metadata.TokenEndpointAuthMethod);
        Assert.Equal(ApplicationTypes.Native, metadata.ApplicationType);
        Assert.Equal("Example MCP Client", metadata.ClientName);
    }

    [Theory]
    [InlineData("https://client.example.com/other.json")]
    [InlineData("https://client.example.com:443/metadata.json")]
    [InlineData("https://CLIENT.example.com/metadata.json")]
    public void ADocumentNamingAnotherClientId_IsRefused(string documentClientId)
        => AssertRefused(Document($$"""{"client_id":"{{documentClientId}}"}"""));

    [Theory]
    [InlineData("""{"client_id":null}""")]
    [InlineData("""{"client_id":42}""")]
    public void ADocumentWithoutAClientIdString_IsRefused(string json)
        => AssertRefused(Document(json));

    [Fact]
    public void ADocumentWithoutAClientId_IsRefused()
    {
        var document = Document();
        document.Remove("client_id");
        AssertRefused(document);
    }

    // CIMD draft section 4.1 bans client_secret and private key material, and jwks_uri together with jwks
    [Theory]
    [InlineData("""{"client_secret":"s3cret"}""")]
    [InlineData("""{"client_secret_expires_at":0}""")]
    [InlineData("""{"jwks_uri":"https://client.example.com/jwks","jwks":{"keys":[]}}""")]
    [InlineData("""{"jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b","d":"c"}]}}""")]
    [InlineData("""{"jwks":{"keys":[{"kty":"RSA","n":"a","e":"AQAB","p":"c"}]}}""")]
    [InlineData("""{"jwks":{"keys":[{"kty":"RSA","n":"a","e":"AQAB","oth":[]}]}}""")]
    [InlineData("""{"jwks":{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}}""")]
    public void ADocumentCarryingASecret_IsRefused(string json) => AssertRefused(Document(json));

    [Fact]
    public void AnAkpInClientMetadata_MustContainOnlyPublicMaterial()
    {
        var key = new JsonObject
        {
            ["kty"] = "AKP",
            ["alg"] = "ML-DSA-44",
            ["pub"] = System.Buffers.Text.Base64Url.EncodeToString(new byte[1312]),
        };
        var document = Document();
        document["jwks"] = new JsonObject { ["keys"] = new JsonArray(key) };
        Read(document);
        key["priv"] = System.Buffers.Text.Base64Url.EncodeToString(new byte[32]);
        AssertRefused(document);
    }

    // CIMD draft section 5: "MUST assume ... none", not the RFC 7591 section 2 default
    [Fact]
    public void ADocumentNamingNoMethod_IsAPublicClient()
        => Assert.Equal(ClientAuthenticationMethods.None, Read(Document()).TokenEndpointAuthMethod);

    // CIMD draft section 5.1: a client offering none and private_key_jwt should be taken as private_key_jwt
    [Fact]
    public void AMethodProvingTheClient_IsChosenOverNone()
        => Assert.Equal(
            ClientAuthenticationMethods.PrivateKeyJwt,
            Read(Document(
                """{"token_endpoint_auth_methods_supported":["none","private_key_jwt"],"jwks_uri":"https://client.example.com/jwks"}"""))
                .TokenEndpointAuthMethod);

    [Fact]
    public void NoneIsChosen_WhenTheServerSupportsNothingElseOffered()
        => Assert.Equal(
            ClientAuthenticationMethods.None,
            Read(
                Document("""{"token_endpoint_auth_methods_supported":["none","private_key_jwt"]}"""),
                CreateReader(authenticationMethods: [ClientAuthenticationMethods.None])).TokenEndpointAuthMethod);

    [Fact]
    public void TheSingularMethod_IsReadWithoutTheList()
        => Assert.Equal(
            ClientAuthenticationMethods.PrivateKeyJwt,
            Read(Document("""{"token_endpoint_auth_method":"private_key_jwt"}""")).TokenEndpointAuthMethod);

    [Theory]
    // Section 5: the singular value "MUST be included within token_endpoint_auth_methods_supported"
    [InlineData("""{"token_endpoint_auth_methods_supported":["none"],"token_endpoint_auth_method":"private_key_jwt"}""")]
    // Section 4.1: no "method based around a shared symmetric secret", wherever it is declared
    [InlineData("""{"token_endpoint_auth_methods_supported":["private_key_jwt","client_secret_basic"]}""")]
    [InlineData("""{"token_endpoint_auth_method":"client_secret_post"}""")]
    [InlineData("""{"token_endpoint_auth_method":"client_secret_jwt"}""")]
    [InlineData("""{"token_endpoint_auth_methods_supported":"none"}""")]
    [InlineData("""{"token_endpoint_auth_methods_supported":[1]}""")]
    [InlineData("""{"token_endpoint_auth_method":["none"]}""")]
    public void AMethodDeclarationBreakingARule_IsRefused(string json) => AssertRefused(Document(json));

    // CIMD draft section 5: no supported method among those declared means invalid_client
    [Fact]
    public void ADocumentOfferingOnlyUnsupportedMethods_IsRefused()
        => AssertRefused(
            Document("""{"token_endpoint_auth_methods_supported":["private_key_jwt"]}"""),
            CreateReader(authenticationMethods: [ClientAuthenticationMethods.None]));

    // CIMD draft section 6: filter grant_types and response_types to the intersection, rejecting an empty one
    [Fact]
    public void GrantAndResponseTypes_AreFilteredToWhatTheServerSupports()
    {
        var metadata = Read(Document(
            """{"grant_types":["authorization_code","urn:example:unknown","refresh_token"],"response_types":["code","code token"]}"""));

        Assert.Equal([GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], metadata.GrantTypes);
        Assert.Equal([[ResponseTypes.Code]], metadata.ResponseTypes);
    }

    [Fact]
    public void AGrantTypeTheHostDoesNotAllow_IsFilteredOut()
        => Assert.Equal(
            [GrantTypes.AuthorizationCode],
            Read(
                Document("""{"grant_types":["authorization_code","refresh_token"]}"""),
                CreateReader(allowedGrantTypes: [GrantTypes.AuthorizationCode])).GrantTypes);

    // A document is anybody's
    [Fact]
    public void ByDefault_ADocumentKeepsOnlyTheGrantsAnEndUserTakesPartIn()
        => Assert.Equal(
            [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            Read(Document("""{"grant_types":["authorization_code","client_credentials","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]}""")).GrantTypes);

    [Fact]
    public void AGrantTheHostOpensToDocuments_IsKeptForAClientProvingItself()
        => Assert.Equal(
            [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials],
            Read(
                Document("""{"grant_types":["authorization_code","client_credentials"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://client.example.com/jwks"}"""),
                CreateReader(documentGrantTypes: [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials])).GrantTypes);

    // RFC 6749 section 4.4: client credentials "MUST only be used by confidential clients"
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    public void AGrantForConfidentialClients_IsNeverKeptForAPublicOne(string grantType)
        => Assert.Equal(
            [GrantTypes.AuthorizationCode],
            Read(
                Document($$"""{"grant_types":["authorization_code","{{grantType}}"]}"""),
                CreateReader(documentGrantTypes: [GrantTypes.AuthorizationCode, grantType])).GrantTypes);

    [Fact]
    public void AResponseTypeWhoseGrantIsDropped_IsDroppedWithIt()
    {
        var metadata = Read(
            Document("""{"response_types":["code","code id_token"],"grant_types":["authorization_code","implicit"]}"""),
            CreateReader(responseTypeParts: [ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token]));

        Assert.Equal([GrantTypes.AuthorizationCode], metadata.GrantTypes);
        Assert.Equal([[ResponseTypes.Code]], metadata.ResponseTypes);
    }

    [Fact]
    public void ADocumentOfOnlyResponseTypesWhoseGrantsAreDropped_IsRefused()
        => AssertRefused(
            Document("""{"response_types":["id_token"],"grant_types":["implicit","refresh_token"]}"""),
            CreateReader(responseTypeParts: [ResponseTypes.Code, ResponseTypes.IdToken]));

    [Fact]
    public void ADocumentOfOnlyGrantTypesTheHostDoesNotAllow_IsRefused()
        => AssertRefused(
            Document("""{"grant_types":["refresh_token"],"response_types":[]}"""),
            CreateReader(allowedGrantTypes: [GrantTypes.AuthorizationCode]));

    [Fact]
    public void ANullGrantOrResponseType_IsDropped()
    {
        var metadata = Read(Document("""{"grant_types":[null,"authorization_code"],"response_types":[null,"code"]}"""));

        Assert.Equal([GrantTypes.AuthorizationCode], metadata.GrantTypes);
        Assert.Equal([[ResponseTypes.Code]], metadata.ResponseTypes);
    }

    [Theory]
    [InlineData("""{"response_types":[null]}""")]
    [InlineData("""{"grant_types":["urn:example:unknown"]}""")]
    [InlineData("""{"response_types":["token"]}""")]
    public void ADocumentOfNoSupportedGrantOrResponseType_IsRefused(string json) => AssertRefused(Document(json));

    [Fact]
    public void ADocumentDeclaringNoResponseType_IsKeptWithNone()
        => Assert.Empty(Read(Document("""{"grant_types":["refresh_token"],"response_types":[]}""")).ResponseTypes);

    [Theory]
    [InlineData("""["https://client.example.com/cb"]""", ApplicationTypes.Web)]
    [InlineData("""["http://127.0.0.1:3000/cb","com.example.app:/cb"]""", ApplicationTypes.Native)]
    [InlineData("""["http://[::1]/cb"]""", ApplicationTypes.Native)]
    [InlineData("""["https://client.example.com/cb","http://127.0.0.1/cb"]""", ApplicationTypes.Web)]
    [InlineData("""[]""", ApplicationTypes.Web)]
    public void ADocumentNamingNoApplicationType_IsTypedByItsRedirectUris(string redirectUris, string expected)
    {
        var document = Document();
        document["redirect_uris"] = JsonNode.Parse(redirectUris);

        Assert.Equal(expected, Read(document).ApplicationType);
    }

    [Theory]
    [InlineData("redirect_uris", """["javascript:alert(document.domain)//x"]""")]
    [InlineData("redirect_uris", """["data:text/html,x"]""")]
    [InlineData("redirect_uris", """["myapp:/cb"]""")]
    [InlineData("redirect_uris", """["http://client.example.com/cb"]""")]
    [InlineData("redirect_uris", """["cb"]""")]
    [InlineData("jwks_uri", "\"jwks\"")]
    [InlineData("sector_identifier_uri", "\"http://client.example.com/sector\"")]
    [InlineData("backchannel_client_notification_endpoint", "\"http://client.example.com/ciba\"")]
    [InlineData("post_logout_redirect_uris", """["javascript:alert(1)"]""")]
    [InlineData("frontchannel_logout_uri", "\"javascript:alert(1)\"")]
    [InlineData("backchannel_logout_uri", "\"http://client.example.com/logout\"")]
    [InlineData("client_uri", "\"javascript:alert(1)\"")]
    [InlineData("logo_uri", "\"data:image/png;base64,AA==\"")]
    [InlineData("policy_uri", "\"http://client.example.com/policy\"")]
    [InlineData("tos_uri", "\"javascript:alert(1)\"")]
    [InlineData("initiate_login_uri", "\"http://client.example.com/login\"")]
    [InlineData("jwks_uri", "\"http://client.example.com/jwks\"")]
    [InlineData("request_uris", """["http://client.example.com/request"]""")]
    // Section 10.7 holds "any URLs contained within a Client ID Metadata Document" to the special-purpose registries
    [InlineData("jwks_uri", "\"https://[64:ff9b::808:808]/jwks\"")]
    [InlineData("sector_identifier_uri", "\"https://[2002:808:808::]/sector\"")]
    [InlineData("request_uris", """["https://192.0.2.1/request"]""")]
    [InlineData("backchannel_logout_uri", "\"https://[::ffff:0:a00:1]/logout\"")]
    [InlineData("jwks_uri", "\"https://[::ffff:808:808]/jwks\"")]
    public void AUriADocumentMayNotHold_IsRefused(string member, string value)
    {
        var document = Document();
        document[member] = JsonNode.Parse(value);
        AssertRefused(document);
    }

    [Theory]
    [InlineData("jwks_uri", "\"https://internal.example.com/jwks\"")]
    [InlineData("sector_identifier_uri", "\"https://internal.example.com/sector\"")]
    [InlineData("backchannel_logout_uri", "\"https://internal.example.com/logout\"")]
    [InlineData("backchannel_client_notification_endpoint", "\"https://internal.example.com/ciba\"")]
    [InlineData("request_uris", """["https://internal.example.com/admin"]""")]
    public void AUriTheHostAllowsForItsServices_IsRefused(string member, string value)
    {
        var document = Document();
        document[member] = JsonNode.Parse(value);

        Assert.NotNull(Read(document));
        AssertRefused(document, CreateReader(allowedDestinations: [new Uri("https://internal.example.com/")]));
    }

    [Theory]
    [InlineData("jwks_uri", "\"https://[2001:4860:4860::8888]/jwks\"")]
    public void AUriNamingAPublicAddress_IsKept(string member, string value)
    {
        var document = Document();
        document[member] = JsonNode.Parse(value);
        Assert.NotNull(Read(document));
    }

    [Theory]
    [InlineData("""["https://client.example.com/cb"]""")]
    [InlineData("""["http://127.0.0.1:3000/cb","http://localhost/cb","http://[::1]/cb"]""")]
    [InlineData("""["com.example.app:/cb"]""")]
    public void ARedirectUriOfAWebOrNativeClient_IsKept(string redirectUris)
    {
        var document = Document();
        document["redirect_uris"] = JsonNode.Parse(redirectUris);
        Assert.NotEmpty(Read(document).RedirectUris!);
    }

    [Theory]
    [InlineData("""{"pkce_required":false}""")]
    [InlineData("""{"pkce_required":false,"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://client.example.com/jwks"}""")]
    public void ADocumentTurningPkceOff_StillRequiresIt(string json)
        => Assert.True(Read(Document(json)).PkceRequired);

    // A ping or push notification endpoint could not be held to the rule of CIMD draft section 10.7
    [Theory]
    [InlineData("ping")]
    [InlineData("push")]
    public void ADocumentAskingForBackchannelNotifications_LosesTheBackchannelGrantAlone(string mode)
    {
        var metadata = Read(
            Document($$"""
                {"grant_types":["authorization_code","{{GrantTypes.Ciba}}"],"backchannel_token_delivery_mode":"{{mode}}",
                 "backchannel_client_notification_endpoint":"https://client.example.com/ciba"}
                """),
            CreateReader(grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Ciba], documentGrantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Ciba]));

        Assert.Equal([GrantTypes.AuthorizationCode], metadata.GrantTypes);
        Assert.Null(metadata.BackChannelTokenDeliveryMode);
        Assert.Null(metadata.BackChannelClientNotificationEndpoint);
    }

    [Theory]
    [InlineData("ping")]
    [InlineData("push")]
    public void ADocumentAskingOnlyForBackchannelNotifications_IsRefused(string mode)
        => AssertRefused(
            Document($$"""
                {"grant_types":["{{GrantTypes.Ciba}}"],"response_types":[],"backchannel_token_delivery_mode":"{{mode}}",
                 "backchannel_client_notification_endpoint":"https://client.example.com/ciba"}
                """),
            CreateReader(grantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Ciba], documentGrantTypes: [GrantTypes.AuthorizationCode, GrantTypes.Ciba]));

    // CIBA Core 1.0 sections 7.1 and 10.1 require client authentication, so a public client loses grant and mode.
    // An authenticating client keeps the mode even without the grant: its pairwise sector may be taken from it
    [Theory]
    [InlineData(null, true, true, false, false)]
    [InlineData(null, false, true, false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, true, true, true, true)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false, true, true, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, true, false, true, false)]
    public async Task ADocumentPollingForBackchannelTokens_KeepsTheModeOnlyForAClientProvingItself(
        string? authenticationMethod,
        bool declaresGrant,
        bool hostServesGrant,
        bool modeKept,
        bool grantKept)
    {
        var authentication = authenticationMethod is null
            ? string.Empty
            : $$""","token_endpoint_auth_method":"{{authenticationMethod}}","jwks_uri":"https://client.example.com/jwks" """;
        var grantTypes = declaresGrant
            ? $"\"authorization_code\",\"{GrantTypes.Ciba}\""
            : "\"authorization_code\"";
        string[] served = hostServesGrant
            ? [GrantTypes.AuthorizationCode, GrantTypes.Ciba]
            : [GrantTypes.AuthorizationCode];
        var metadata = Read(
            Document($$"""
                {"grant_types":[{{grantTypes}}],"backchannel_token_delivery_mode":"poll"{{authentication}}}
                """),
            CreateReader(grantTypes: served, documentGrantTypes: served));

        Assert.Equal(grantKept, metadata.GrantTypes.Contains(GrantTypes.Ciba));
        Assert.Contains(GrantTypes.AuthorizationCode, metadata.GrantTypes);
        Assert.Equal(modeKept ? BackchannelTokenDeliveryModes.Poll : null, metadata.BackChannelTokenDeliveryMode);

        var backChannelCheck = new BackChannelAuthenticationValidator(Mock.Of<IJsonWebTokenValidator>());
        Assert.Null(await backChannelCheck.ValidateAsync(
            SingleIssuer.Tenant, new ClientRegistrationValidationContext(metadata)));
    }

    [Fact]
    public async Task APublicDocumentPollingWithANotificationEndpoint_LosesBoth()
    {
        var metadata = Read(Document("""
            {"backchannel_token_delivery_mode":"poll","backchannel_client_notification_endpoint":"https://client.example.com/notify"}
            """));

        Assert.Null(metadata.BackChannelTokenDeliveryMode);
        Assert.Null(metadata.BackChannelClientNotificationEndpoint);

        var backChannelCheck = new BackChannelAuthenticationValidator(Mock.Of<IJsonWebTokenValidator>());
        Assert.Null(await backChannelCheck.ValidateAsync(
            SingleIssuer.Tenant, new ClientRegistrationValidationContext(metadata)));
    }

    [Fact]
    public void ANamedApplicationType_IsKept()
        => Assert.Equal(
            ApplicationTypes.Web,
            Read(Document("""{"application_type":"web","redirect_uris":["http://127.0.0.1/cb"]}""")).ApplicationType);

    [Fact]
    public void AMemberOfTheWrongShape_IsRefused()
        => AssertRefused(Document("""{"redirect_uris":"https://client.example.com/cb"}"""));
}
