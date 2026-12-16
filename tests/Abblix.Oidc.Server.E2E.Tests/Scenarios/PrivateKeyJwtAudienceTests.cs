// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 10070 section 4, case B: "MUST reject any JWT that does not contain its issuer identifier as its sole audience
// value", at the endpoints authenticating a client besides the token and pushed authorization request endpoints.
public class PrivateKeyJwtAudienceTests(TestFactory factory) : TestBase(factory)
{
    private const string Introspection = "introspection";
    private const string Revocation = "revocation";
    private const string BackChannelAuthentication = "backchannel_authentication";
    private const string DeviceAuthorization = "device_authorization";

    // Each refusal is paired with the same request naming the issuer alone, which is served: the audience is the fault.
    [Theory]
    [InlineData(Introspection)]
    [InlineData(Revocation)]
    [InlineData(BackChannelAuthentication)]
    [InlineData(DeviceAuthorization)]
    public async Task AnAssertionNotNamingTheIssuerAlone_IsRefusedAsInvalidClient(string endpointName)
    {
        // A host reaching the end-user, so a backchannel authentication its client starts is served
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Replace(ServiceDescriptor
                    .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>())));
        using var http = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(http);
        var clientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var clientId = await RegisterAsync(http, discovery, clientKey);
        var (endpoint, form) = RequestTo(endpointName, discovery);
        var issuer = discovery.Issuer.OriginalString;

        foreach (var audiences in new[]
                 {
                     new[] { discovery.TokenEndpoint.OriginalString },
                     new[] { endpoint.OriginalString },
                     new[] { issuer, "https://another-server.example.com" },
                 })
        {
            using var refused = await PostAsync(host, http, endpoint, form, clientId, clientKey, audiences);

            var body = await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.False(refused.IsSuccessStatusCode, $"accepted [{string.Join(", ", audiences)}]: {body}");
            Assert.Equal(
                ErrorCodes.InvalidClient,
                JsonNode.Parse(body)![ErrorResponse.Parameters.Error]?.GetValue<string>());
        }

        using var served = await PostAsync(host, http, endpoint, form, clientId, clientKey, [issuer]);
        var servedBody = await served.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(served.IsSuccessStatusCode, $"{(int)served.StatusCode}: {servedBody}");
    }

    private static (Uri Endpoint, Dictionary<string, string> Form) RequestTo(
        string endpointName, DiscoveryDocument discovery) => endpointName switch
    {
        Introspection => (discovery.IntrospectionEndpoint!,
            new Dictionary<string, string> { [IntrospectionRequest.Parameters.Token] = "any-token" }),
        Revocation => (discovery.RevocationEndpoint!,
            new Dictionary<string, string> { [RevocationRequest.Parameters.Token] = "any-token" }),
        BackChannelAuthentication => (discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = ReachableUserDeviceHandler.Subject,
            }),
        DeviceAuthorization => (discovery.DeviceAuthorizationEndpoint!,
            new Dictionary<string, string> { [DeviceAuthorizationRequest.Parameters.Scope] = Scopes.OpenId }),
        _ => throw new ArgumentOutOfRangeException(nameof(endpointName), endpointName, null),
    };

    // Registered as any new client is, so held to the issuer alone as its audience.
    private static async Task<string> RegisterAsync(HttpClient http, DiscoveryDocument discovery, RsaJsonWebKey clientKey)
    {
        var registered = await RegisterClientAsync(http, discovery, new JsonObject
        {
            [RegistrationMembers.ClientName] = $"private-key-jwt-{Guid.NewGuid():N}",
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(
                GrantTypes.ClientCredentials, GrantTypes.Ciba, GrantTypes.DeviceAuthorization),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RegistrationMembers.TokenEndpointAuthSigningAlg] = SigningAlgorithms.RS256,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(
                new JsonWebKeySet([clientKey.Sanitize(includePrivateKeys: false)])),
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
        });

        return registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
    }

    // A fresh jti each time, so no assertion is refused as a replay.
    private static async Task<HttpResponseMessage> PostAsync(
        WebApplicationFactory<Program> host,
        HttpClient http,
        Uri endpoint,
        Dictionary<string, string> form,
        string clientId,
        RsaJsonWebKey clientKey,
        string[] audiences)
    {
        var now = TimeProvider.System.GetUtcNow();
        var assertion = await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = clientKey.KeyId },
                Payload =
                {
                    JwtId = Guid.NewGuid().ToString("N"),
                    Issuer = clientId,
                    Subject = clientId,
                    Audiences = audiences,
                    IssuedAt = now,
                    NotBefore = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            clientKey);

        var request = new Dictionary<string, string>(form)
        {
            [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
            [ClientRequest.Parameters.ClientAssertion] = assertion,
        };
        return await FormPostHelpers.PostFormAsync(http, endpoint, request);
    }
}
