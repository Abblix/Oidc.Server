// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// A request naming the user stays pending until the suite answers it in the user's place.
public sealed class ConformanceUserDevice(
    ConformanceUser user,
    ISessionIdGenerator sessionIdGenerator,
    TimeProvider clock) : IUserDeviceAuthenticationHandler
{
    private const string DeviceIdentityProvider = "conformance-device";

    public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
        TenantDefinition tenant, ValidBackChannelAuthenticationRequest request)
    {
        if (!user.IsNamedBy(request.Model.LoginHint))
        {
            // CIBA Core 1.0 section 13: "The OpenID Provider is not able to identify which end-user the Client wishes
            // to be authenticated by means of the hint provided in the request"
            return Task.FromResult<Result<AuthSession, OidcError>>(
                new OidcError(ErrorCodes.UnknownUserId, "The hint names no user this host knows"));
        }

        return Task.FromResult<Result<AuthSession, OidcError>>(new AuthSession(
            ConformanceUser.Subject,
            sessionIdGenerator.GenerateSessionId(),
            clock.GetUtcNow(),
            DeviceIdentityProvider));
    }

    public static async Task<bool> AnswerAsync(
        TenantDefinition tenant,
        string authReqId,
        string action,
        IBackChannelRequestStorage storage,
        IAuthenticationCompletionHandler completion,
        TimeProvider clock)
    {
        if (await storage.TryGetAsync(tenant, authReqId) is not { } pending)
            return false;

        var expiresIn = pending.ExpiresAt - clock.GetUtcNow();
        switch (action)
        {
            case "allow":
                await completion.CompleteAsync(tenant, authReqId, pending, expiresIn);
                return true;

            case "deny":
                await completion.DenyAsync(tenant, authReqId, expiresIn);
                return true;

            default:
                return false;
        }
    }
}
