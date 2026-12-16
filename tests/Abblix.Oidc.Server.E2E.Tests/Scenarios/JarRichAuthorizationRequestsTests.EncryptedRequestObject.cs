// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ConfigurationMembers = Abblix.Oidc.Server.Model.ConfigurationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9101 section 6.1: an encrypted request object is accepted only under an algorithm a published
// tenant key opens, and discovery lists exactly those.
public partial class JarRichAuthorizationRequestsTests
{
    [Fact]
    public async Task EncryptedRequestObject_IsAcceptedUnderTheListedAlgorithmOnly()
    {
        var serverKey = JsonWebKeyFactory.CreateRsa(
            PublicKeyUsages.Encryption,
            EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await using var host = CreateHostWithEncryptionKeys(serverKey);
        var client = CreateClientFor(host);

        var document = await FetchDiscoveryJsonAsync(client);
        Assert.Equal(
            [EncryptionAlgorithms.KeyManagement.RsaOaep256],
            StringsOf(document, ConfigurationMembers.RequestObjectEncryptionAlgValuesSupported));
        Assert.NotEmpty(StringsOf(document, ConfigurationMembers.RequestObjectEncryptionEncValuesSupported));

        var discovery = await FetchDiscoveryAsync(client);
        var signing = await RegisterSigningClientAsync(client, discovery);
        var publicKey = serverKey.Sanitize(includePrivateKeys: false);

        var accepted = await PushEncryptedAsync(
            client, discovery, signing, publicKey, EncryptionAlgorithms.KeyManagement.RsaOaep256);
        Assert.True(accepted.StatusCode == HttpStatusCode.Created, await DescribeAsync(accepted));

        // The client encrypts to the same public key under an algorithm the key does not declare
        var refused = await PushEncryptedAsync(
            client, discovery, signing, publicKey with { Algorithm = null }, EncryptionAlgorithms.KeyManagement.RsaOaep);
        Assert.True(refused.StatusCode == HttpStatusCode.BadRequest, await DescribeAsync(refused));
        var error = JsonNode.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(ErrorCodes.InvalidRequestObject, error[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // RFC 9101 section 10.5: a client with require_signed_request_object is refused an encrypted but
    // unsigned object, claims as the JWE plaintext, and accepted when signed then encrypted.
    [Fact]
    public async Task EncryptedUnsignedRequestObject_IsRefusedForAClientCommittedToSigning()
    {
        var serverKey = JsonWebKeyFactory.CreateRsa(
            PublicKeyUsages.Encryption,
            EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await using var host = CreateHostWithEncryptionKeys(serverKey);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var signing = await RegisterSigningClientAsync(client, discovery);
        var publicKey = serverKey.Sanitize(includePrivateKeys: false);

        var signed = await PushEncryptedAsync(
            client, discovery, signing, publicKey, EncryptionAlgorithms.KeyManagement.RsaOaep256);
        Assert.True(signed.StatusCode == HttpStatusCode.Created, await DescribeAsync(signed));

        var signedObject = await SignRequestObjectAsync(discovery, signing, GeneratePkcePair().Challenge);
        var claimsSet = System.Buffers.Text.Base64Url.DecodeFromChars(signedObject.Split('.')[1]);
        var unsigned = await JwtServices.GetRequiredService<IJsonWebTokenEncryptor>().EncryptAsync(
            claimsSet,
            publicKey,
            tokenType: null,
            contentType: null,
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            TestContext.Current.CancellationToken);
        var refused = await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signing.ClientId,
            [ClientRequest.Parameters.ClientSecret] = signing.ClientSecret,
            [AuthorizationRequest.Parameters.Request] = unsigned,
        });

        Assert.True(refused.StatusCode == HttpStatusCode.BadRequest, await DescribeAsync(refused));
        var error = JsonNode.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(ErrorCodes.InvalidRequestObject, error[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // Encrypted but unsigned proves no more than an unsecured object, so its client_id may be left to the
    // parameter beside it, as OpenID Connect Core 1.0 section 6.1 allows ("if present").
    [Fact]
    public async Task EncryptedUnsignedRequestObjectWithoutClientId_IsServedForTheClientIdBesideIt()
    {
        var serverKey = JsonWebKeyFactory.CreateRsa(
            PublicKeyUsages.Encryption,
            EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await using var host = CreateHostWithEncryptionKeys(serverKey);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = await RegisterUnsecuredObjectClientAsync(client, discovery, ResponseTypes.Code);

        var claimsSet = Encoding.UTF8.GetBytes(
            UnsecuredObjectClaims(clientId, discovery.Issuer, ResponseTypes.Code, namesIssuer: true).ToJsonString());
        var encrypted = await JwtServices.GetRequiredService<IJsonWebTokenEncryptor>().EncryptAsync(
            claimsSet,
            serverKey.Sanitize(includePrivateKeys: false),
            tokenType: null,
            contentType: null,
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            TestContext.Current.CancellationToken);

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.Request] = encrypted,
        });

        Assert.False(string.IsNullOrEmpty(code));
    }

    // RSA1_5 is opt-in, so a host that did not register it does not list it.
    [Fact]
    public async Task Discovery_ListsTheRsaAlgorithms_ForAnRsaKeyDeclaringNone()
    {
        await using var host = CreateHostWithEncryptionKeys(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption));
        var client = CreateClientFor(host);

        var document = await FetchDiscoveryJsonAsync(client);

        Assert.Equal(
            [
                EncryptionAlgorithms.KeyManagement.RsaOaep,
                EncryptionAlgorithms.KeyManagement.RsaOaep256,
            ],
            StringsOf(document, ConfigurationMembers.RequestObjectEncryptionAlgValuesSupported).Order(StringComparer.Ordinal));
    }

    // The shared host configures no encryption key, so both members are omitted, as OpenID Connect
    // Discovery 1.0 section 4.2 requires of a claim with zero elements.
    [Fact]
    public async Task Discovery_OmitsRequestObjectEncryption_WithoutAnEncryptionKey()
    {
        var document = await FetchDiscoveryJsonAsync(CreateClient());

        // The control: the document is read and request objects are accepted, so an absent member means omitted
        Assert.True(document.TryGetProperty(ConfigurationMembers.RequestObjectSigningAlgValuesSupported, out _));
        Assert.False(document.TryGetProperty(ConfigurationMembers.RequestObjectEncryptionAlgValuesSupported, out _));
        Assert.False(document.TryGetProperty(ConfigurationMembers.RequestObjectEncryptionEncValuesSupported, out _));
    }

    private WebApplicationFactory<Program> CreateHostWithEncryptionKeys(params JsonWebKey[] keys)
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.PostConfigure<TestTenantSettings>(tenant => tenant.EncryptionKeys = keys)));

    private static async Task<JsonElement> FetchDiscoveryJsonAsync(HttpClient client)
    {
        var json = await client.GetStringAsync(
            "/.well-known/openid-configuration",
            TestContext.Current.CancellationToken);
        return JsonDocument.Parse(json).RootElement.Clone();
    }

    private static string[] StringsOf(JsonElement document, string member)
        => document.GetProperty(member).EnumerateArray().Select(item => item.GetString()!).ToArray();

    private static async Task<HttpResponseMessage> PushEncryptedAsync(
        HttpClient client,
        Model.DiscoveryDocument discovery,
        SigningClient signing,
        JsonWebKey serverKey,
        string keyManagementAlgorithm)
    {
        var signed = await SignRequestObjectAsync(discovery, signing, GeneratePkcePair().Challenge);
        var encrypted = await JwtServices.GetRequiredService<IJsonWebTokenEncryptor>().EncryptAsync(
            Encoding.UTF8.GetBytes(signed),
            serverKey,
            tokenType: null,
            contentType: JsonWebTokenTypes.Jwt,
            keyManagementAlgorithm,
            EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            TestContext.Current.CancellationToken);

        return await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signing.ClientId,
            [ClientRequest.Parameters.ClientSecret] = signing.ClientSecret,
            [AuthorizationRequest.Parameters.Request] = encrypted,
        });
    }

    private static async Task<string> DescribeAsync(HttpResponseMessage response)
        => $"{(int)response.StatusCode}: "
           + await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
}
