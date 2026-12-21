// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Tests.Shared;

namespace Abblix.Oidc.Server.Conformance.TestHost;

public static class ConformanceServer
{
    public static TenantDefinition DeclareTenant(Uri issuer, Uri mtlsBase, IEnumerable<ClientInfo> clients) => new()
    {
        Id = "conformance",
        Issuer = issuer,
        MtlsBaseUri = mtlsBase,
        Clients = [..clients],
        LoginUri = new Uri("/login", UriKind.Relative),
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],

        // The suite's sector identifier modules run only against a server advertising pairwise subjects
        PairwiseSubject = new PairwiseSubjectSettings { Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) },

        // The suite registers its clients dynamically, which needs the key their secrets are kept encrypted with
        ClientSecretEncryption = new ClientSecretEncryptionSettings
        {
            Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        },
    };

    public static void Configure(OidcOptions options, TenantDefinition tenant)
    {
        options.Tenants.Add(tenant);

        // The suite registers a fresh client for every test and carries no token to register with
        options.RequireInitialAccessToken = false;

        // The OpenID Connect plans write the token endpoint as assertion audience (Core section 9) and ask offline
        // access beside a browser-borne token, so clients keep both, against RFC 10070 and Core section 17.4.
        options.NewClientOptions = options.NewClientOptions with
        {
            ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint,
            AllowOfflineAccessWithUserAgentAccessToken = true,
        };

        // The plans register implicit, hybrid, CIBA and machine clients without a token
        EveryGrantTypeForNewClients.Apply(options);

        // The server's own tokens take one algorithm, and the FAPI clients' profiles admit only PS256 and ES256, which
        // the tenant's key, declaring no algorithm, produces
        foreach (var serviceToken in new[]
                 {
                     options.ServiceTokens.AccessToken,
                     options.ServiceTokens.RefreshToken,
                     options.ServiceTokens.RegistrationAccessToken,
                     options.ServiceTokens.InitialAccessToken,
                 })
        {
            serviceToken.Signing.Algorithm = SigningAlgorithms.PS256;
        }
    }
}
