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
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A registration and an update name an authentication method only together with what the method works by.
/// </summary>
public class AuthenticationMethodCredentialsTests(TestFactory factory) : TestBase(factory)
{
    private const string KeysUri = "https://client.example.com/jwks";
    private const string SubjectDn = "CN=client.example.com";

    public static TheoryData<string?, string?, string?, string?, bool> Metadata => new()
    {
        // RFC 8705 section 2.2: the certificate is one of the client's keys, whatever name it carries
        { ClientAuthenticationMethods.SelfSignedTlsClientAuth, null, null, SubjectDn, false },
        { ClientAuthenticationMethods.SelfSignedTlsClientAuth, null, KeysUri, null, true },
        { ClientAuthenticationMethods.SelfSignedTlsClientAuth, null, KeysUri, SubjectDn, true },

        // RFC 7591 section 2: a method is named, or left out for the default, as a null member is
        { string.Empty, null, null, null, false },
        { null, null, null, null, true },

        // OpenID Connect Core 1.0 section 9: an HMAC is keyed with the secret, any other signature with a private key
        { ClientAuthenticationMethods.PrivateKeyJwt, SigningAlgorithms.HS256, KeysUri, null, false },
        { ClientAuthenticationMethods.PrivateKeyJwt, SigningAlgorithms.PS256, KeysUri, null, true },
        { ClientAuthenticationMethods.PrivateKeyJwt, null, KeysUri, null, true },
        { ClientAuthenticationMethods.ClientSecretJwt, SigningAlgorithms.RS256, null, null, false },
        { ClientAuthenticationMethods.ClientSecretJwt, SigningAlgorithms.HS256, null, null, true },

        // A method signing no assertion reads no algorithm
        { ClientAuthenticationMethods.ClientSecretBasic, SigningAlgorithms.HS256, null, null, true },
        { ClientAuthenticationMethods.ClientSecretPost, SigningAlgorithms.RS256, null, null, true },
        { ClientAuthenticationMethods.None, SigningAlgorithms.HS256, null, null, true },
    };

    [Theory]
    [MemberData(nameof(Metadata))]
    public async Task A_registration_names_a_method_with_what_it_works_by(
        string? method, string? algorithm, string? keysUri, string? subjectDn, bool accepted)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!,
            MetadataOf(method, algorithm, keysUri, subjectDn),
            TestContext.Current.CancellationToken);

        await AssertAnswerAsync(response, accepted ? HttpStatusCode.Created : HttpStatusCode.BadRequest);
    }

    [Theory]
    [MemberData(nameof(Metadata))]
    public async Task An_update_names_a_method_with_what_it_works_by(
        string? method, string? algorithm, string? keysUri, string? subjectDn, bool accepted)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        // Registered with the same method, so the secret it was issued serves the update
        var registered = await RegisterClientAsync(client, discovery, MetadataOf(
            string.IsNullOrEmpty(method) ? ClientAuthenticationMethods.ClientSecretBasic : method, null, KeysUri, null));

        var metadata = MetadataOf(method, algorithm, keysUri, subjectDn);
        metadata[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        using var update = new HttpRequestMessage(
            HttpMethod.Put,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute));
        update.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(metadata);
        using var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        await AssertAnswerAsync(response, accepted ? HttpStatusCode.OK : HttpStatusCode.BadRequest);
    }

    private static JsonObject MetadataOf(string? method, string? algorithm, string? keysUri, string? subjectDn)
    {
        var metadata = new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback"),
            [RequestMembers.TokenEndpointAuthMethod] = method,
        };
        if (algorithm is not null)
            metadata[RequestMembers.TokenEndpointAuthSigningAlg] = algorithm;
        if (keysUri is not null)
            metadata[RequestMembers.JwksUri] = keysUri;
        if (subjectDn is not null)
            metadata[RequestMembers.TlsClientAuthSubjectDn] = subjectDn;
        return metadata;
    }

    private static async Task AssertAnswerAsync(HttpResponseMessage response, HttpStatusCode expected)
    {
        Assert.Equal(expected, response.StatusCode);
        if (expected != HttpStatusCode.BadRequest)
            return;

        var body = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, body!["error"]!.GetValue<string>());
    }
}
