// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A member of a registration sent as <c>null</c> is a member left out: RFC 7592 section 2.2 treats the two alike, and
/// RFC 7591 section 2 lets the server put a default in place of a requested value.
/// </summary>
public class RegistrationNullMembersTests(TestFactory factory) : TestBase(factory)
{
    private static readonly RsaJsonWebKey SigningKey =
        JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

    [Theory]
    [InlineData(RequestMembers.ResponseTypes, """["code"]""")]
    [InlineData(RequestMembers.GrantTypes, """["authorization_code"]""")]
    [InlineData(RequestMembers.ApplicationType, "\"web\"")]
    [InlineData(RequestMembers.PostLogoutRedirectUris, "[]")]
    public async Task A_member_sent_as_null_takes_its_default(string member, string expected)
    {
        var client = CreateClient();
        var metadata = Metadata();
        metadata[member] = null;

        var registered = await RegisterClientAsync(client, await FetchDiscoveryAsync(client), metadata);
        Assert.Equal(expected, registered[member]?.ToJsonString());

        metadata[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        using var update = new HttpRequestMessage(
            HttpMethod.Put, registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>());
        update.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(metadata);
        using var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(expected, (await AssertAnsweredAsync(response))[member]?.ToJsonString());
    }

    // RFC 7517 section 5: a member of a key set that is not understood is ignored, and the other keys still verify
    [Theory]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, """{"keys":[null,KEY]}""", ErrorCodes.InvalidGrant)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, """{"keys":[null]}""", ErrorCodes.InvalidClient)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, """{"keys":null}""", ErrorCodes.InvalidClient)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, "{}", ErrorCodes.InvalidClient)]
    public async Task A_client_registered_with_a_null_in_its_key_set_is_answered_at_the_token_endpoint(
        string authenticationMethod, string keySet, string expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = Metadata();
        metadata[RequestMembers.TokenEndpointAuthMethod] = authenticationMethod;
        metadata[RequestMembers.Jwks] = KeySet(keySet, SigningKey);
        var clientId = (await RegisterClientAsync(client, discovery, metadata))[ResponseMembers.ClientId]!
            .GetValue<string>();

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = "no-such-code",
                [ClientRequest.Parameters.ClientId] = clientId,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await AssertionOfAsync(clientId),
            });

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(expected, body["error"]?.GetValue<string>());
    }

    [Fact]
    public async Task A_null_beside_an_encryption_key_leaves_the_key_usable()
    {
        var client = CreateClient();
        var metadata = Metadata();
        metadata[RequestMembers.IdTokenEncryptedResponseAlg] = EncryptionAlgorithms.KeyManagement.RsaOaep;
        metadata[RequestMembers.Jwks] = KeySet(
            """{"keys":[null,KEY]}""",
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep));

        var registered = await RegisterClientAsync(client, await FetchDiscoveryAsync(client), metadata);

        Assert.Single(registered[RequestMembers.Jwks]!["keys"]!.AsArray());
    }

    private static JsonObject Metadata() => new()
    {
        [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
        [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
    };

    private static JsonNode? KeySet(string keySet, JsonWebKey key)
        => JsonNode.Parse(keySet.Replace(
            "KEY", JsonSerializer.Serialize(key.Sanitize(includePrivateKeys: false)), StringComparison.Ordinal));

    private async Task<string> AssertionOfAsync(string clientId)
    {
        var now = TimeProvider.System.GetUtcNow();
        var assertion = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = clientId,
                Subject = clientId,
                Audiences = [TestConstants.Issuer],
                JwtId = Guid.NewGuid().ToString("N"),
                IssuedAt = now,
                ExpiresAt = now.AddMinutes(1),
            },
        };
        return await Factory.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(assertion, SigningKey);
    }
}
