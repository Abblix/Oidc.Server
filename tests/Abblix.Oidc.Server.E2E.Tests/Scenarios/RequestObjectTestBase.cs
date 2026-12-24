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
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// Shared steps of the scenarios whose authorization request travels as a signed request object (RFC 9101).
/// </summary>
public abstract class RequestObjectTestBase(TestFactory factory) : TestBase(factory)
{
    private static readonly IServiceProvider JwtServices = new ServiceCollection()
        .AddSingleton(TimeProvider.System)
        .AddLogging()
        .AddJsonWebTokens()
        .BuildServiceProvider();

    /// <summary>How long a signed request object is valid.</summary>
    protected static readonly TimeSpan RequestObjectLifetime = TimeSpan.FromMinutes(1);

    /// <summary>A client registered with the key its request object is signed with.</summary>
    protected sealed record SignedRequest(string ClientId, string ClientSecret, string RequestObject);

    /// <summary>A valid authorization code request without a client, so a scenario changes one parameter of it.</summary>
    protected static Dictionary<string, string> CodeRequestParameters()
    {
        var (_, challenge) = GeneratePkcePair();
        return new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
    }

    /// <summary>
    /// Registers a client, with <paramref name="registeredWith"/> added to its metadata, and signs a request object
    /// carrying <paramref name="parameters"/> for it.
    /// </summary>
    protected static async Task<SignedRequest> SignRequestAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        IReadOnlyDictionary<string, string> parameters,
        string? hostedAt = null,
        JsonObject? registeredWith = null,
        bool withClientId = true)
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var publicKey = new RsaJsonWebKey
        {
            Algorithm = key.Algorithm,
            Usage = key.Usage,
            KeyId = key.KeyId,
            Exponent = key.Exponent,
            Modulus = key.Modulus,
        };

        var registration = new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
            [RegistrationMembers.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(new JsonWebKeySet([publicKey])),
        };
        if (hostedAt is not null)
            registration[RegistrationMembers.RequestUris] = new JsonArray { hostedAt };

        foreach (var (name, value) in registeredWith ?? [])
            registration[name] = value?.DeepClone();

        var registered = await RegisterClientAsync(client, discovery, registration);
        var clientId = registered[AuthorizationRequest.Parameters.ClientId]!.GetValue<string>();
        var clientSecret = registered[ClientRequest.Parameters.ClientSecret]!.GetValue<string>();

        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, KeyId = key.KeyId },
            Payload =
            {
                Issuer = clientId,
                Audiences = [discovery.Issuer.OriginalString],
                IssuedAt = now,
                ExpiresAt = now + RequestObjectLifetime,
            },
        };
        if (withClientId)
            token.Payload.Json[AuthorizationRequest.Parameters.ClientId] = clientId;
        foreach (var (name, value) in parameters)
            token.Payload.Json[name] = value;

        var requestObject = await JwtServices.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
        return new SignedRequest(clientId, clientSecret, requestObject);
    }
}
