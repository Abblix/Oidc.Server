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

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// Reports the user reached and never as having answered: the pending request is the state under test.
internal sealed class ReachableUserDeviceHandler(TimeProvider clock) : IUserDeviceAuthenticationHandler
{
    // The end user a client names in its login_hint
    public const string Subject = "e2e-subject";

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Major Code Smell", "S1172",
        Justification = "The parameters belong to the interface; this stand-in answers the same way at every tenant.")]
    public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
        TenantDefinition tenant,
        ValidBackChannelAuthenticationRequest request)
        => Task.FromResult<Result<AuthSession, OidcError>>(new AuthSession(
            Subject: Subject,
            SessionId: Guid.NewGuid().ToString("N"),
            AuthenticationTime: clock.GetUtcNow(),
            IdentityProvider: "e2e-test"));
}
