// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.DeviceAuthorization;

/// <summary>
/// Implements storage for device authorization requests as defined in RFC 8628.
/// Stores requests by device_code (for client polling) with a secondary index by user_code (for user verification).
/// Redemption of a device code is a removing read, which the storage is required to perform
/// indivisibly - so how far one winner is guaranteed is that storage's answer rather than this
/// class's.
/// </summary>
/// <param name="logger">Records a secondary-index entry left behind, which nothing else reports.</param>
/// <param name="fingerprints">Names a device code or a user code in a record by its fingerprint.</param>
/// <param name="storage">Holds the request and its user-code index, and decides who redeems.</param>
/// <param name="keyFactory">The factory for generating standardized storage keys.</param>
/// <param name="timeProvider">Provides the current time for seeding the request's absolute expiry.</param>
public partial class DeviceAuthorizationStorage(
    ILogger<DeviceAuthorizationStorage> logger,
    CredentialFingerprints fingerprints,
    IEntityStorage storage,
    IEntityStorageKeyFactory keyFactory,
    TimeProvider timeProvider) : IDeviceAuthorizationStorage
{
    /// <inheritdoc />
    public async Task StoreAsync(TenantDefinition tenant, [Credential] string deviceCode, DeviceAuthorizationRequest request, TimeSpan expiresIn)
    {
        // The expiry is persisted so a polling client cannot extend the code: each later write's TTL derives from this
        // instant (RFC 8628 section 3.2).
        request.ExpiresAt = timeProvider.GetUtcNow() + expiresIn;

        var options = new StorageOptions { AbsoluteExpirationRelativeToNow = expiresIn };

        // Built before anything is written, so a tenant the reference cannot name is refused with nothing stored
        var reference = ReferenceTo(tenant, deviceCode);

        await storage.SetAsync(reference.Key, request, options);

        // The user code leads to the record by its storage key, never by the device code: the device code
        // redeems the tokens once the user approves, and a value is read by more than the key list is.
        await storage.SetAsync(
            keyFactory.DeviceAuthorizationUserCodeKey(tenant, request.UserCode),
            reference.Key,
            options);
    }

    /// <inheritdoc />
    public Task<DeviceAuthorizationRequest?> TryGetByDeviceCodeAsync(TenantDefinition tenant, [Credential] string deviceCode)
        => TryGetAsync(tenant, ReferenceTo(tenant, deviceCode));

    /// <inheritdoc />
    public Task<DeviceAuthorizationRequest?> TryGetAsync(TenantDefinition tenant, DeviceAuthorizationReference reference)
        => IsOf(tenant, reference)
            ? storage.GetAsync<DeviceAuthorizationRequest>(reference.Key, removeOnRetrieval: false)
            : Task.FromResult<DeviceAuthorizationRequest?>(null);

    /// <inheritdoc />
    public async Task<(DeviceAuthorizationReference Reference, DeviceAuthorizationRequest Request)?>
        TryGetByUserCodeAsync(TenantDefinition tenant, [Credential] string userCode)
    {
        var key = await storage.GetAsync<string>(
            keyFactory.DeviceAuthorizationUserCodeKey(tenant, userCode),
            removeOnRetrieval: false);

        if (key == null)
            return null;

        var reference = new DeviceAuthorizationReference(key) { Space = TenantKey.SpaceOf(tenant) };
        var request = await TryGetAsync(tenant, reference);
        if (request == null)
            return null;

        return (reference, request);
    }

    /// <inheritdoc />
    public Task UpdateAsync(TenantDefinition tenant, DeviceAuthorizationReference reference, DeviceAuthorizationRequest request, TimeSpan expiresIn)
    {
        if (!IsOf(tenant, reference))
            return Task.CompletedTask;

        // The TTL is the caller's, derived from the fixed ExpiresAt (RFC 8628 section 3.2), so polling cannot extend
        // the code and no second clock read races the expiry.
        return storage.SetAsync(
            reference.Key,
            request,
            new StorageOptions { AbsoluteExpirationRelativeToNow = expiresIn });
    }

    private DeviceAuthorizationReference ReferenceTo(TenantDefinition tenant, string deviceCode)
        => new(keyFactory.DeviceAuthorizationRequestKey(tenant, deviceCode)) { Space = TenantKey.SpaceOf(tenant) };

    /// <summary>
    /// Whether <paramref name="reference"/> was issued at <paramref name="tenant"/>: another tenant reads and writes
    /// none of that tenant's records through it. The reference answers by the tenant it was issued at rather than
    /// by how its key is spelled, because a host's key factory may put its own namespace on the keys.
    /// </summary>
    private static bool IsOf(TenantDefinition tenant, DeviceAuthorizationReference reference)
        => string.Equals(reference.Space, TenantKey.SpaceOf(tenant), StringComparison.Ordinal);

    /// <inheritdoc />
    public async Task RemoveAsync(TenantDefinition tenant, [Credential] string deviceCode)
    {
        // The secondary index is best effort: a store refusing it must not turn the token endpoint's expired or denied
        // grant error into a server fault. The request is still removed after this.
        var request = await TryGetByDeviceCodeAsync(tenant, deviceCode);
        if (request != null)
        {
            var userCodeKey = keyFactory.DeviceAuthorizationUserCodeKey(tenant, request.UserCode);
            try
            {
                await storage.RemoveAsync(userCodeKey);
            }
            catch (Exception exception)
            {
                LogUserCodeIndexNotRemovedBeforeDiscard(exception, fingerprints.Of(request.UserCode));
            }
        }

        // Not guarded: removing the request is the point of this method, and reporting success would leave a live
        // record behind.
        await storage.RemoveAsync(keyFactory.DeviceAuthorizationRequestKey(tenant, deviceCode));
    }

    /// <summary>
    /// Claims a device authorization request by device code, deciding presence and removing it in one
    /// protocol, so that a caller told it removed the request is the only caller that can be told so.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This method claims the device code and then tidies its user-code index entry. Only the claim is
    /// indivisible; the tidying is a separate call whose failure is logged and swallowed, because
    /// whether the index went is a different question from whether this caller took the code. What the
    /// user code parameter is still for is on the parameter itself, and it is no longer the cost of a
    /// read: the claim returns the record, which carries the right one.
    /// </para>
    /// <para>
    /// <strong>Use Case:</strong> This method is used in the Device Authorization Grant flow (RFC 8628)
    /// when exchanging an authorized device code for tokens. The claim keeps two token requests from both
    /// being told they took one device code, however many processes are polling. What it does not reach
    /// is a decision landing after the claim: that path re-reads the record and refuses, which leaves a
    /// window one store round trip wide rather than none. The Atomicity note below says what the claim
    /// itself reaches.
    /// </para>
    /// <para>
    /// <strong>Atomicity:</strong> The claim is a removing read, which <see cref="IEntityStorage"/> requires
    /// to be indivisible, so no competitor can take the code between the read and the removal. How far that
    /// reaches beyond one process is the registered storage's answer: the one built over a distributed cache
    /// serializes redemptions within a process and no further. It covers the claim and nothing after it -
    /// the user-code index is tidied by a later call, and best-effort.
    /// </para>
    /// <para>
    /// One way the code is still consumed with nobody told they took it survives, and it is not a race: the
    /// storage turns the removed bytes back into a record AFTER deleting them, so a record it cannot read -
    /// a shape changed under a rolling deploy, a serializer that dispatches differently between versions -
    /// is gone and the caller gets the failure rather than the code. Nothing here can put it back, because
    /// the delete has already happened at the server.
    /// </para>
    /// </remarks>
    /// <param name="tenant">The tenant the request belongs to.</param>
    /// <param name="deviceCode">The device code identifying the authorization request to remove.</param>
    /// <param name="userCode">The user code of THAT request, used to find its secondary index entry.
    /// Nothing here checks the two belong together, so a caller passing a code from a different request
    /// removes that other request's index entry instead, leaving a live request findable only by its
    /// device code. The claim now returns the record, which carries the right user code, so this
    /// parameter has stopped being the only way to find the entry and is kept because the interface
    /// publishes it.</param>
    /// <returns>
    /// A task that completes when the operation finishes, containing true when this caller removed the
    /// request. False means the request was not there to remove: either another caller took it, or it
    /// expired, or it never existed.
    /// <para>
    /// The index cleanup that runs after the claim cannot change that answer either way. Removing the
    /// user-code index is a different question from whether this caller took the code, so a refusal is logged
    /// and the true stands. The entry left behind is the one the caller's own user code named, which need
    /// not be the removed request's, and it carries its own expiry either way.
    /// </para>
    /// </returns>
    public async Task<bool> TryRemoveAsync(TenantDefinition tenant, [Credential] string deviceCode, [Credential] string userCode)
    {
        var claimed = await storage.GetAsync<DeviceAuthorizationRequest>(
            keyFactory.DeviceAuthorizationRequestKey(tenant, deviceCode),
            removeOnRetrieval: true);

        var removed = claimed != null;
        if (!removed)
            return false;

        // The device code is already consumed, so a failure to tidy the index must not turn issued tokens into a server
        // fault; the entry expires on its own. Logged, as nothing else would report it.
        try
        {
            await storage.RemoveAsync(keyFactory.DeviceAuthorizationUserCodeKey(tenant, userCode));
        }
        catch (Exception exception)
        {
            // Logs the DEVICE code: the user code passed in may not belong to the request just claimed.
            LogUserCodeIndexNotRemovedAfterClaim(exception, fingerprints.Of(deviceCode));
        }

        return true;
    }
}
