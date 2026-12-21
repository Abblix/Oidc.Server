// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// Not a default header: a DPoP proof is bound to one method and URI, so each request needs its own.
internal static class HttpClientDPoPExtensions
{
    public static HttpRequestMessage WithDPoPHeader(this HttpRequestMessage request, string proofJwt)
    {
        request.Headers.Add(HttpRequestHeaders.DPoP, proofJwt);
        return request;
    }
}
