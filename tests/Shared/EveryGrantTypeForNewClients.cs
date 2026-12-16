// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Oidc.Server.Common.Configuration;

namespace Abblix.Tests.Shared;

// New clients get only the code and refresh token grants by default, while these test hosts drive every flow.
public static class EveryGrantTypeForNewClients
{
    public static readonly string[] GrantTypes =
    [
        Oidc.GrantTypes.AuthorizationCode,
        Oidc.GrantTypes.RefreshToken,
        Oidc.GrantTypes.Implicit,
        Oidc.GrantTypes.ClientCredentials,
        Oidc.GrantTypes.Password,
        Oidc.GrantTypes.Ciba,
        Oidc.GrantTypes.JwtBearer,
        Oidc.GrantTypes.DeviceAuthorization,
        Oidc.GrantTypes.TokenExchange,
    ];

    public static void Apply(OidcOptions options)
        => options.NewClientOptions = options.NewClientOptions with { AllowedGrantTypes = GrantTypes };
}
