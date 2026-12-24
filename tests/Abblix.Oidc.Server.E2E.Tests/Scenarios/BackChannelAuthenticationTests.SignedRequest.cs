// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// CIBA Core 1.0 section 7.1.1: what a signed authentication request carries and how it is signed.
public partial class BackChannelAuthenticationTests
{
    // The client publishes it too, so an HS256 request object verifies and is refused only for being symmetric.
    private static readonly OctetJsonWebKey SharedKey = JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS256);

    [Theory]
    [InlineData(null)]
    [InlineData(JwtClaimTypes.Issuer)]
    [InlineData(JwtClaimTypes.Audience)]
    [InlineData(JwtClaimTypes.ExpiresAt)]
    [InlineData(JwtClaimTypes.IssuedAt)]
    [InlineData(JwtClaimTypes.NotBefore)]
    [InlineData(JwtClaimTypes.JwtId)]
    public Task A_signed_request_carries_every_registered_claim(string? omitted)
        => AssertAnsweredAsync(omitted is null, omitted, (token, ciba) =>
        {
            if (omitted is null)
                return;

            token.Payload.Json.Remove(omitted);
            NameTheSignerOtherwise(token, ciba, omitted);
        });

    // A null exp, iat or nbf names no time (a null exp would never expire); a null or empty iss or jti names nothing.
    [Theory]
    [InlineData(JwtClaimTypes.Issuer, null)]
    [InlineData(JwtClaimTypes.Issuer, "")]
    [InlineData(JwtClaimTypes.Audience, null)]
    [InlineData(JwtClaimTypes.ExpiresAt, null)]
    [InlineData(JwtClaimTypes.IssuedAt, null)]
    [InlineData(JwtClaimTypes.NotBefore, null)]
    [InlineData(JwtClaimTypes.JwtId, null)]
    [InlineData(JwtClaimTypes.JwtId, "")]
    public Task A_registered_claim_of_a_signed_request_has_a_value(string claim, string? value)
        => AssertAnsweredAsync(accepted: false, omitted: null, (token, ciba) =>
        {
            token.Payload.Json[claim] = value is null ? null : JsonValue.Create(value);
            NameTheSignerOtherwise(token, ciba, claim);
        });

    // "The Audience claim MUST contain the value of the Issuer Identifier for the OP"
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task A_signed_request_names_the_issuer_as_its_audience(bool namesIssuer)
        => AssertAnsweredAsync(namesIssuer, omitted: null, (token, _, discovery) =>
            token.Payload.Audiences = namesIssuer
                ? ["https://elsewhere.example.com", discovery.Issuer.OriginalString]
                : [discovery.BackChannelAuthenticationEndpoint!.OriginalString]);

    // "The JWT MUST be secured with an asymmetric signature"
    [Theory]
    [InlineData(SigningAlgorithms.None, false)]
    [InlineData(SigningAlgorithms.HS256, false)]
    [InlineData(SigningAlgorithms.RS256, true)]
    [InlineData(SigningAlgorithms.PS256, true)]
    public Task A_signed_request_carries_an_asymmetric_signature(string algorithm, bool accepted)
        => AssertAnsweredAsync(accepted, omitted: null, (token, _) => token.Header.Algorithm = algorithm);

    // A null iss leaves the signer to client_id
    private static void NameTheSignerOtherwise(JsonWebToken token, CibaClient ciba, string changedClaim)
    {
        if (changedClaim == JwtClaimTypes.Issuer)
            token.Payload.Json[ClientRequest.Parameters.ClientId] = ciba.ClientId;
    }

    private Task AssertAnsweredAsync(bool accepted, string? omitted, Action<JsonWebToken, CibaClient> change)
        => AssertAnsweredAsync(accepted, omitted, (token, ciba, _) => change(token, ciba));

    private async Task AssertAnsweredAsync(
        bool accepted, string? omitted, Action<JsonWebToken, CibaClient, DiscoveryDocument> change)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterSigningCibaClientAsync(client, discovery);
        var requestObject = await SignedRequestAsync(
            host, discovery, ciba, token => change(token, ciba, discovery));

        if (omitted is not null)
        {
            var payload = JsonNode.Parse(Base64Url.DecodeFromChars(requestObject.Split('.')[1]))!.AsObject();
            Assert.False(payload.ContainsKey(omitted), $"the object still carries {omitted}");
        }

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Request] = requestObject,
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.True(
            response.StatusCode == (accepted ? HttpStatusCode.OK : HttpStatusCode.BadRequest),
            $"{(int)response.StatusCode}: {body}");
        Assert.Equal(accepted ? null : ErrorCodes.InvalidRequest, body[ResponseParameters.Error]?.GetValue<string>());
    }

    /// <summary>A signed request the server accepts, with <paramref name="change"/> applied before it is signed.</summary>
    private static async Task<string> SignedRequestAsync(
        WebApplicationFactory<Program> host,
        DiscoveryDocument discovery,
        CibaClient issuer,
        Action<JsonWebToken>? change = null)
    {
        var now = ClockOf(host).GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Issuer = issuer.ClientId,
                Audiences = [discovery.Issuer.OriginalString],
                JwtId = Guid.NewGuid().ToString("N"),
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(5),
            },
        };
        token.Payload.Json[CibaParameters.Scope] = Scopes.OpenId;
        token.Payload.Json[CibaParameters.LoginHint] = LoginHint;
        change?.Invoke(token);

        JsonWebKey? key = token.Header.Algorithm switch
        {
            SigningAlgorithms.None => null,
            SigningAlgorithms.HS256 => SharedKey,
            _ => ProfiledClientKey,
        };
        token.Header.KeyId = key?.KeyId;
        return await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
    }

    private static async Task<CibaClient> RegisterSigningCibaClientAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(
                new JsonWebKeySet([ProfiledClientKey.Sanitize(includePrivateKeys: false), SharedKey])),
        });

        return new CibaClient(
            registered[RegistrationResponse.ClientId]!.GetValue<string>(),
            registered[RegistrationResponse.ClientSecret]!.GetValue<string>());
    }
}
