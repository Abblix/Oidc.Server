// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Conformance.TestHost;

public static class ConformanceServer
{
    public static void Configure(OidcOptions options, Uri issuer, Uri mtlsBase, IReadOnlyList<ClientInfo> clients)
    {
        options.Issuer = issuer.OriginalString;
        options.Discovery.MtlsBaseUri = mtlsBase;
        options.Clients = clients;
        options.LoginUri = new Uri("/login", UriKind.Relative);
        options.SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)];

        // The suite registers a fresh client for every test and carries no token to register with
        options.RequireInitialAccessToken = false;

        // The server's own tokens take one algorithm, and the FAPI clients' profiles admit only PS256 and ES256, which
        // the server's key, declaring no algorithm, produces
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
