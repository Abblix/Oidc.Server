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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// What a client's authentication assertion may name as its audience: the issuer or the requested endpoint, and the
/// issuer alone, as a string, for a client its host holds to it (RFC 10070 section 4).
/// </summary>
public class ClientAssertionAudienceTests(TestFactory factory) : TestBase(factory)
{
    private const string KeyClientId = "assertion-key";
    private const string SecretClientId = "assertion-secret";
    private const string SharedSecret = "an-assertion-secret-long-enough-for-hs256";

    private const ClientAssertionAudiences WithTokenEndpoint =
        ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint;

    private const ClientAssertionAudiences WithBackChannelEndpoint =
        ClientAssertionAudiences.Issuer | ClientAssertionAudiences.BackChannelAuthenticationEndpoint;

    private static readonly RsaJsonWebKey ClientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    /// <summary>The forms of the audience claim an assertion is sent with.</summary>
    public enum Audience
    {
        Issuer,
        TokenEndpoint,
        BackChannelAuthenticationEndpoint,
        IssuerInAnArray,
        IssuerBesideAnotherServer,
        IssuerBesideANumber,
        AnotherServer,
    }

    [Theory]
    [InlineData(null, Audience.Issuer, true)]
    [InlineData(null, Audience.TokenEndpoint, true)]
    [InlineData(null, Audience.IssuerBesideAnotherServer, true)]
    [InlineData(null, Audience.AnotherServer, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.Issuer, true)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.TokenEndpoint, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.IssuerInAnArray, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.IssuerBesideAnotherServer, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.IssuerBesideANumber, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.AnotherServer, false)]
    [InlineData(null, Audience.BackChannelAuthenticationEndpoint, false)]
    [InlineData(WithTokenEndpoint, Audience.Issuer, true)]
    [InlineData(WithTokenEndpoint, Audience.TokenEndpoint, true)]
    [InlineData(WithTokenEndpoint, Audience.BackChannelAuthenticationEndpoint, false)]
    [InlineData(WithBackChannelEndpoint, Audience.TokenEndpoint, false)]
    [InlineData(WithBackChannelEndpoint, Audience.BackChannelAuthenticationEndpoint, true)]
    public async Task An_assertion_signed_by_a_private_key_is_held_to_the_audiences_of_its_client(
        ClientAssertionAudiences? audiences, Audience audience, bool accepted)
        => await AssertAuthenticationAsync(KeyClientId, audiences, audience, accepted);

    [Theory]
    [InlineData(null, Audience.Issuer, true)]
    [InlineData(null, Audience.TokenEndpoint, true)]
    [InlineData(null, Audience.IssuerBesideAnotherServer, true)]
    [InlineData(null, Audience.AnotherServer, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.Issuer, true)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.TokenEndpoint, false)]
    [InlineData(ClientAssertionAudiences.Issuer, Audience.IssuerBesideAnotherServer, false)]
    [InlineData(null, Audience.BackChannelAuthenticationEndpoint, false)]
    [InlineData(WithTokenEndpoint, Audience.TokenEndpoint, true)]
    [InlineData(WithBackChannelEndpoint, Audience.TokenEndpoint, false)]
    [InlineData(WithBackChannelEndpoint, Audience.BackChannelAuthenticationEndpoint, true)]
    public async Task An_assertion_signed_by_a_shared_secret_is_held_to_the_audiences_of_its_client(
        ClientAssertionAudiences? audiences, Audience audience, bool accepted)
        => await AssertAuthenticationAsync(SecretClientId, audiences, audience, accepted);

    // CIBA Core 1.0 section 7.1: the server accepts "its Issuer Identifier, Token Endpoint URL, or Backchannel
    // Authentication Endpoint URL as values that identify it as an intended audience". The client is authenticated
    // before the login hint is asked for.
    [Theory]
    [InlineData(Audience.Issuer)]
    [InlineData(Audience.TokenEndpoint)]
    [InlineData(Audience.BackChannelAuthenticationEndpoint)]
    public async Task The_backchannel_endpoint_accepts_every_audience_a_client_is_granted(Audience audience)
    {
        await using var host = CreateHost(WithTokenEndpoint | WithBackChannelEndpoint);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.BackChannelAuthenticationEndpoint!, new Dictionary<string, string>
            {
                [BackChannelAuthenticationRequest.Parameters.Scope] = Scopes.OpenId,
                [ClientRequest.Parameters.ClientId] = KeyClientId,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] =
                    await SignAsync(host, KeyClientId, AudienceClaim(discovery, audience)),
            });

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(ErrorCodes.InvalidRequest, body[ResponseParameters.Error]!.GetValue<string>());
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData(ClientAssertionAudiences.Issuer, false)]
    [InlineData(WithTokenEndpoint, true)]
    public async Task A_registered_client_takes_the_audiences_set_for_new_clients(
        ClientAssertionAudiences? audiences, bool endpointAccepted)
    {
        await using var host = CreateHost(options => options.NewClientOptions.ClientAssertionAudiences = audiences);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(ClientJwks()),
        });
        var clientId = registered[RegistrationResponse.ClientId]!.GetValue<string>();

        await AssertAnswerAsync(host, client, discovery, clientId, Audience.TokenEndpoint, endpointAccepted);
        await AssertAnswerAsync(host, client, discovery, clientId, Audience.Issuer, accepted: true);
    }

    [Fact]
    public async Task A_request_object_keeps_its_audiences_for_a_client_held_to_the_issuer()
    {
        await using var host = CreateHost(ClientAssertionAudiences.Issuer);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();
        var requestObject = await SignAsync(
            host, KeyClientId, AudienceClaim(discovery, Audience.IssuerBesideAnotherServer), new JsonObject
            {
                [AuthorizationRequest.Parameters.ClientId] = KeyClientId,
                [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
                [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
                [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
                [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
                [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            });

        var pushed = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = KeyClientId,
            [AuthorizationRequest.Parameters.Request] = requestObject,
            [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
            [ClientRequest.Parameters.ClientAssertion] =
                await SignAsync(host, KeyClientId, AudienceClaim(discovery, Audience.Issuer)),
        });

        Assert.NotNull(pushed[AuthorizationRequest.Parameters.RequestUri]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_host_whose_set_lacks_the_issuer_does_not_start(bool forNewClients)
    {
        await using var host = forNewClients
            ? CreateHost(options => options.NewClientOptions.ClientAssertionAudiences = ClientAssertionAudiences.TokenEndpoint)
            : CreateHost(ClientAssertionAudiences.TokenEndpoint);

        Assert.Throws<OptionsValidationException>(() => CreateClientFor(host));
    }

    private async Task AssertAuthenticationAsync(
        string clientId, ClientAssertionAudiences? audiences, Audience audience, bool accepted)
    {
        await using var host = CreateHost(audiences);
        var client = CreateClientFor(host);
        await AssertAnswerAsync(host, client, await FetchDiscoveryAsync(client), clientId, audience, accepted);
    }

    private static async Task AssertAnswerAsync(
        WebApplicationFactory<Program> host,
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        Audience audience,
        bool accepted)
    {
        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
            [ClientRequest.Parameters.ClientAssertion] = await SignAsync(host, clientId, AudienceClaim(discovery, audience)),
        });

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(accepted ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, response.StatusCode);
        if (!accepted)
            Assert.Equal(ErrorCodes.InvalidClient, body[ResponseParameters.Error]!.GetValue<string>());
    }

    private static JsonNode AudienceClaim(DiscoveryDocument discovery, Audience audience)
    {
        var issuer = discovery.Issuer.OriginalString;
        const string anotherServer = "https://other.example.com";
        return audience switch
        {
            Audience.Issuer => issuer,
            Audience.TokenEndpoint => discovery.TokenEndpoint.OriginalString,
            Audience.BackChannelAuthenticationEndpoint => discovery.BackChannelAuthenticationEndpoint!.OriginalString,
            Audience.IssuerInAnArray => new JsonArray(issuer),
            Audience.IssuerBesideAnotherServer => new JsonArray(issuer, anotherServer),
            Audience.IssuerBesideANumber => new JsonArray(issuer, 5),
            Audience.AnotherServer => anotherServer,
            _ => throw new ArgumentOutOfRangeException(nameof(audience), audience, null),
        };
    }

    private static async Task<string> SignAsync(
        WebApplicationFactory<Program> host, string clientId, JsonNode audience, JsonObject? claims = null)
    {
        JsonWebKey key = clientId == SecretClientId
            ? new OctetJsonWebKey
            {
                Algorithm = SigningAlgorithms.HS256,
                KeyValue = Encoding.UTF8.GetBytes(SharedSecret),
            }
            : ClientKey;
        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = clientId == SecretClientId ? SigningAlgorithms.HS256 : SigningAlgorithms.RS256 },
            Payload = new JsonWebTokenPayload(claims ?? [])
            {
                Issuer = clientId,
                Subject = clientId,
                JwtId = Guid.NewGuid().ToString("N"),
                IssuedAt = now,
                ExpiresAt = now.AddMinutes(1),
            },
        };
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        return await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
    }

    private WebApplicationFactory<Program> CreateHost(ClientAssertionAudiences? audiences)
        => CreateHost(options => options.Clients =
        [
            ..options.Clients,
            new ClientInfo(KeyClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
                Jwks = ClientJwks(),
                RedirectUris = [new Uri(TestConstants.RedirectUri)],
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials, GrantTypes.Ciba],
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
                ClientAssertionAudiences = audiences,
            },
            new ClientInfo(SecretClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
                ClientSecrets = [new ClientSecret { Value = SharedSecret }],
                AllowedGrantTypes = [GrantTypes.ClientCredentials],
                ClientAssertionAudiences = audiences,
            },
        ]);

    private WebApplicationFactory<Program> CreateHost(Action<OidcOptions> configure)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure(configure)));

    // Reached on the issuer's own host, where a deployed server publishes its endpoints
    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = new Uri(TestConstants.Issuer),
        });

    private static JsonWebKeySet ClientJwks() => new([ClientKey.Sanitize(includePrivateKeys: false)]);
}
