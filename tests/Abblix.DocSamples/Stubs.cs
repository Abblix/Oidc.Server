// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;

namespace Abblix.DocSamples.Stubs;

// Stubs stay in this namespace: NoStubShadowsATypeTheLibraryShips checks only it, so a stub elsewhere
// could carry a shipped type's name unnoticed.
internal sealed class MyDeviceAuthHandler : IUserDeviceAuthenticationHandler
{
    public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
        TenantDefinition tenant,
        ValidBackChannelAuthenticationRequest request)
    {
        // Never invoked: the sample documents the registration, not what a handler does.
        throw new NotSupportedException(
            $"{nameof(MyDeviceAuthHandler)} stands in for an integrator's handler and is never invoked.");
    }
}
