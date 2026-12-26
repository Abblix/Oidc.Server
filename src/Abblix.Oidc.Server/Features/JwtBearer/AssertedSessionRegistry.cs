// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Google.Protobuf.WellKnownTypes;

namespace Abblix.Oidc.Server.Features.JwtBearer;

/// <summary>
/// Keeps the sessions assertions opened in the entity storage.
/// </summary>
/// <param name="storage">Where the record is written and read.</param>
/// <param name="keyFactory">Names the record.</param>
/// <param name="issuerProvider">Tells which issuers are trusted, so the storage is read for their sessions alone.</param>
/// <param name="timeProvider">Dates the record.</param>
public class AssertedSessionRegistry(
    IEntityStorage storage,
    IEntityStorageKeyFactory keyFactory,
    IJwtBearerIssuerProvider issuerProvider,
    TimeProvider timeProvider) : IAssertedSessionRegistry
{
    /// <inheritdoc />
    public Task RecordAsync(TenantDefinition tenant, string sessionId, ClientInfo clientInfo)
    {
        var openedAt = timeProvider.GetUtcNow();
        return storage.SetAsync(
            keyFactory.AssertedSessionKey(tenant, sessionId),
            new Storages.Proto.AssertedSession { OpenedAt = Timestamp.FromDateTimeOffset(openedAt) },
            new StorageOptions { AbsoluteExpiration = GrantRevocation.LastValidMoment(clientInfo, openedAt) });
    }

    /// <inheritdoc />
    public async Task<bool> IsAssertedAsync(TenantDefinition tenant, AuthSession authSession)
    {
        // The issuer provider logs a name that is no URI as a fault, and a host names its own sign-in freely
        if (!Uri.TryCreate(authSession.IdentityProvider, UriKind.Absolute, out _) ||
            await issuerProvider.GetTrustedIssuerAsync(tenant, authSession.IdentityProvider) is null)
        {
            return false;
        }

        var key = keyFactory.AssertedSessionKey(tenant, authSession.SessionId);
        return await storage.GetAsync<Storages.Proto.AssertedSession>(key, removeOnRetrieval: false) is not null;
    }
}
