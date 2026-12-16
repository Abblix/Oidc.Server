// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Features.DeviceAuthorization;

/// <summary>
/// Implements the user code verification service for the Device Authorization Grant flow (RFC 8628).
/// This service handles the verification, approval, and denial of device authorization requests
/// with built-in brute force protection.
/// </summary>
/// <param name="logger">Records what an approval left behind, since the library cannot supply it.</param>
/// <param name="storage">The storage service for device authorization requests.</param>
/// <param name="rateLimiter">The rate limiter for preventing brute force attacks.</param>
/// <param name="normalizer">Canonicalizes user-entered codes before lookup (RFC 8628 Section 6.1).</param>
/// <param name="requestInfoProvider">Supplies the client IP the rate limiter buckets by. The core reads it
/// through this abstraction rather than the HTTP context so it stays independent of the host, and so a test
/// can drive the limiter without standing up a web host.</param>
/// <param name="timeProvider">Provides the current time for deriving the request's remaining lifetime.</param>
public partial class UserCodeVerificationService(
    ILogger<UserCodeVerificationService> logger,
    IDeviceAuthorizationStorage storage,
    IUserCodeRateLimiter rateLimiter,
    IUserCodeNormalizer normalizer,
    IRequestInfoProvider requestInfoProvider,
    TimeProvider timeProvider) : IUserCodeVerificationService
{
    /// <inheritdoc />
    public async Task<UserCodeVerificationResult> VerifyAsync(TenantDefinition tenant, [Credential] string userCode)
    {
        // Normalized before rate limiting and lookup, so case or dash variants cannot multiply the per-code brute-force
        // budget.
        userCode = normalizer.Normalize(userCode);

        var clientIp = requestInfoProvider.SourceName();

        if (await rateLimiter.CheckAsync(tenant, userCode, clientIp) is { } refusal)
        {
            // A refusal about this code reads as an unknown code, or it would confirm the value is real; one about the
            // source or server says how long to wait.
            return refusal.AboutThisCode
                ? new InvalidUserCode()
                : new TooManyUserCodeAttempts(refusal.RetryAfter);
        }

        var result = await storage.TryGetByUserCodeAsync(tenant, userCode);
        if (result == null)
        {
            // Charged to the source and server budget, not the typed value: a guesser never repeats one, and a count on an
            // unissued value could block a later real code.
            await rateLimiter.RecordUnknownCodeAsync(tenant, clientIp);
            return new InvalidUserCode();
        }

        var (_, request) = result.Value;
        if (request.Status != DeviceAuthorizationStatus.Pending)
        {
            // This value IS a code, so the attempt belongs to it. That is what stops one code being
            // hammered, from one source or from a thousand.
            await rateLimiter.RecordFailureAsync(tenant, userCode, clientIp);
            return new UserCodeAlreadyUsed();
        }

        // Expired is as dead as used, as approval would refuse it silently. It counts as a failure, since a success
        // would reset the per-code counter and let one expired code refill its budget.
        if (!request.HasLifetimeLeft(timeProvider.GetUtcNow(), out _))
        {
            await rateLimiter.RecordFailureAsync(tenant, userCode, clientIp);
            return new InvalidUserCode();
        }

        await rateLimiter.RecordSuccessAsync(tenant, userCode, clientIp);
        // A copy: the stored entries are the baseline at redemption, and a host narrowing in place would move it.
        return new ValidUserCode(
            request.ClientId,
            request.Scope,
            request.Resources,
            (JsonArray?)request.AuthorizationDetails?.DeepClone());
    }

    /// <inheritdoc />
    public async Task<bool> ApproveAsync(TenantDefinition tenant, [Credential] string userCode, AuthorizedGrant authorizedGrant)
    {
        if (await FindDecidableAsync(tenant, userCode) is not var (reference, request, remaining))
            return false;

        // A type the request never asked for would give the device unrequested authority; this is the last place
        // holding both sets.
        if (GrantedAuthorizationDetails.EscapedTypes(request, authorizedGrant) is { Length: > 0 } escaped)
        {
            LogGrantedAuthorizationDetailsExceedTheRequest(
                request.ClientId, string.Join(", ", escaped));

            return false;
        }

        if (!await TryDecideAsync(
                tenant,
                reference,
                remaining,
                current =>
                {
                    current.Status = DeviceAuthorizationStatus.Authorized;
                    // The host builds the grant's context, so whether the client named a scope is set from the
                    // request it answers rather than left to the host to copy
                    current.AuthorizedGrant = authorizedGrant with
                    {
                        AuthorizedAt = timeProvider.GetUtcNow(),
                        Context = authorizedGrant.Context with { ClientNamedNoScope = current.ClientNamedNoScope },
                    };
                }))
        {
            return false;
        }

        // Whether requested entries reach the grant is the host's call, as only its page knows they were shown, so an
        // omission is logged, after the write.
        if (request.AuthorizationDetails is { Count: > 0 } requestedDetails
            && authorizedGrant.Context.AuthorizationDetails is not { Count: > 0 })
        {
            LogGrantedAuthorizationDetailsNotCarried(request.ClientId, requestedDetails.Count);
        }

        return true;
    }

    /// <inheritdoc />
    public async Task<bool> DenyAsync(TenantDefinition tenant, [Credential] string userCode)
    {
        if (await FindDecidableAsync(tenant, userCode) is not var (reference, _, remaining))
            return false;

        return await TryDecideAsync(
            tenant, reference, remaining, current => current.Status = DeviceAuthorizationStatus.Denied);
    }

    /// <summary>
    /// Finds the pending authorization a user code names, for a decision on it, or null when there is nothing to
    /// decide: the attempt is refused by the rate limiter, no authorization carries the code, it is no longer
    /// pending, or its lifetime has run out.
    /// </summary>
    private async Task<(DeviceAuthorizationReference Reference, DeviceAuthorizationRequest Request, TimeSpan Remaining)?>
        FindDecidableAsync(TenantDefinition tenant, [Credential] string userCode)
    {
        userCode = normalizer.Normalize(userCode);

        // Limited as verification is: without it this is the same oracle, uncounted, and the one that grants.
        var clientIp = requestInfoProvider.SourceName();
        if (await rateLimiter.CheckAsync(tenant, userCode, clientIp) is not null)
            return null;

        var result = await storage.TryGetByUserCodeAsync(tenant, userCode);
        if (result == null)
        {
            await rateLimiter.RecordUnknownCodeAsync(tenant, clientIp);
            return null;
        }

        var (reference, request) = result.Value;

        if (request.Status != DeviceAuthorizationStatus.Pending)
        {
            // Charged to the code, as verification charges it: the value names a real authorization and the
            // attempt is against it, whether it arrived here or at the verification step.
            await rateLimiter.RecordFailureAsync(tenant, userCode, clientIp);
            return null;
        }

        // After the fixed lifetime (RFC 8628 section 3.2) nothing is decided, rather than reviving an expired code or
        // writing a record with a non-positive TTL.
        if (!request.HasLifetimeLeft(timeProvider.GetUtcNow(), out var remaining))
        {
            await rateLimiter.RecordFailureAsync(tenant, userCode, clientIp);
            return null;
        }

        return (reference, request, remaining);
    }

    /// <summary>
    /// Applies a decision to the record as it stands NOW, refusing when it has moved on since the user
    /// code was looked up.
    /// </summary>
    /// <remarks>
    /// Everything between the lookup and the write is a window, and a write of the record read earlier
    /// RESTORES it - so a later poll finds an authorized record for a code that was already exchanged,
    /// and a second full token set is issued for one device code. Nothing downstream catches it: the net
    /// the authorization-code path has is the reuse decorator inspecting the claimed grant, and the
    /// device path has no equivalent.
    /// <para>
    /// It takes TWO decisions, and that is the precondition the hazard is easy to state without. While
    /// the record reads Pending no poll CONSUMES it: the only arm that issues anything needs it to read
    /// Authorized first. A poll does remove a pending record once its lifetime is over, and that arm
    /// issues nothing, so it cannot produce the second token set. The sequence therefore needs another
    /// decision to move the record off Pending - which is exactly the clause a guard written only
    /// against a REMOVED record would miss.
    /// </para>
    /// <para>
    /// Re-reading NARROWS the window to one store round trip and does not close it. What closes it is a
    /// store that decides the write - a conditional update, or a claim on a key of its own - which is
    /// what the polling paths now do and what this one still cannot, because it writes the record the
    /// approval lives in. Issue 435 tracks the remaining half.
    /// </para>
    /// </remarks>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="reference">The record to decide on.</param>
    /// <param name="remaining">The lifetime left, applied as the cache TTL so the code cannot be extended.</param>
    /// <param name="decide">Applies the decision to the freshly read record.</param>
    private async Task<bool> TryDecideAsync(
        TenantDefinition tenant,
        DeviceAuthorizationReference reference,
        TimeSpan remaining,
        Action<DeviceAuthorizationRequest> decide)
    {
        var current = await storage.TryGetAsync(tenant, reference);
        if (current is not { Status: DeviceAuthorizationStatus.Pending })
        {
            return false;
        }

        decide(current);
        await storage.UpdateAsync(tenant, reference, current, remaining);
        return true;
    }
}
