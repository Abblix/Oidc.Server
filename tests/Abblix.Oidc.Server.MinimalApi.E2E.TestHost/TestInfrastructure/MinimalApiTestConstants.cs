// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;

namespace Abblix.Oidc.Server.MinimalApi.E2E.TestHost.TestInfrastructure;

public static class MinimalApiTestConstants
{
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test post-logout redirect URI; not a deployment URL.")]
    public const string PostLogoutRedirectUri = "https://client.example.com/logged-out";
}
