// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Features.UserInfo;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

/// <summary>
/// The scopes a service opens to ask for the claims of an authorization, answering with the library's own provider.
/// </summary>
internal static class ScopeClaims
{
    /// <summary>The standard scopes and those a host declares beside them.</summary>
    public static IServiceScopeFactory Of(params ScopeDefinition[] hostScopes)
        => new ServiceCollection()
            .AddOptions<OidcOptions>().Configure(options => options.Scopes = hostScopes).Services
            .AddSingleton<IScopeManager, ScopeManager>()
            .AddSingleton<IScopeClaimsProvider, ScopeClaimsProvider>()
            .BuildServiceProvider()
            .GetRequiredService<IServiceScopeFactory>();
}
