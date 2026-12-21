// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// Handles the Device Code grant type as defined in RFC 8628.
/// This handler validates token requests for the device authorization flow,
/// checking the device code status and returning tokens when authorized.
/// </summary>
/// <param name="logger">Records a refusal the client learns nothing from, and the approval path cannot
/// have reported.</param>
/// <param name="storage">Service for storing and retrieving device authorization requests.</param>
/// <param name="pollSchedule">Holds the instant before which this request's client is told to slow
/// down, under a key of its own so noting it cannot overwrite the user's approval.</param>
/// <param name="keyFactory">Names the key that instant lives under.</param>
/// <param name="authorizationDetailsPolicy">Asks the per-type validators whether the grant's
/// authorization_details are still acceptable, which is the only comparison that can see inside an
/// entry.</param>
/// <param name="timeProvider">Provides access to the current time.</param>
/// <param name="options">Configuration options containing polling interval settings.</param>
public partial class DeviceCodeGrantHandler(
    ILogger<DeviceCodeGrantHandler> logger,
    IDeviceAuthorizationStorage storage,
    IPollScheduleStore pollSchedule,
    IEntityStorageKeyFactory keyFactory,
    IAuthorizationDetailsPolicy authorizationDetailsPolicy,
    TimeProvider timeProvider,
    IOptions<OidcOptions> options) : IAuthorizationGrantHandler
{
    private readonly DeviceGrantRedeemer _redeemer = new(logger, storage, authorizationDetailsPolicy);

    /// <inheritdoc />
    public IEnumerable<string> GrantTypesSupported
    {
        get { yield return GrantTypes.DeviceAuthorization; }
    }

    /// <inheritdoc />
    public async Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(
        TenantDefinition tenant,
        TokenRequest request,
        ClientInfo clientInfo,
        IClientInfoProvider clients,
        CancellationToken cancellationToken)
    {
        // RFC 6749 section 5.2: a missing required parameter is invalid_request, not a server fault.
        if (!request.DeviceCode.HasValue())
        {
            return ErrorFactory.MissingParameter(TokenRequest.Parameters.DeviceCode);
        }

        var deviceRequest = await storage.TryGetByDeviceCodeAsync(tenant, request.DeviceCode);

        // One clock read for the expiry gate and the poll-schedule lifetime, so the entry is never written with a
        // lifetime already run out (RFC 8628 section 3.2).
        var now = timeProvider.GetUtcNow();

        return await DecideAsync(tenant, request.DeviceCode, clientInfo, deviceRequest, now, cancellationToken);
    }

    /// <summary>
    /// Decides the answer from one reading of the stored request.
    /// </summary>
    /// <remarks>
    /// Apart from the entry point because the pending arm reads the record once more and decides again on
    /// what it finds: the user's approval can land between the first read and the answer, and a poll that
    /// says "still pending" while the record says otherwise costs the user a whole polling interval with the
    /// device in front of them. The second decision is reached only for a record that is no longer pending,
    /// so it cannot enter the arm that reads again - the case analysis bounds the recursion, and no flag is
    /// needed to say so.
    /// </remarks>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="deviceCode">The device code being redeemed, already known to be present.</param>
    /// <param name="clientInfo">The client the answer goes to.</param>
    /// <param name="deviceRequest">What the store held when it was read, or null when it held nothing.</param>
    /// <param name="now">The one clock reading this answer is decided on.</param>
    /// <param name="cancellationToken">Abandons the decision when the caller stops waiting.</param>
    private async Task<Result<AuthorizedGrant, OidcError>> DecideAsync(
        TenantDefinition tenant,
        [Credential] string deviceCode,
        ClientInfo clientInfo,
        Features.DeviceAuthorization.DeviceAuthorizationRequest? deviceRequest,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var deviceAuthOptions = options.Value.DeviceAuthorization
            .NotNull(nameof(OidcOptions.DeviceAuthorization));
        var pollingInterval = deviceAuthOptions.PollingInterval;

        switch (deviceRequest)
        {
            // An evicted expired code is still told expired_token (RFC 8628 section 3.5): the answer comes from what the
            // client sent, confirming nothing about which codes were issued.
            case null when ExpiringIdentifier.HasExpired(deviceCode, now):
                return new OidcError(ErrorCodes.ExpiredToken, "The device code has expired");

            // Any other code the storage does not hold is an invalid grant (RFC 6749 section 5.2)
            case null:
                return new OidcError(ErrorCodes.InvalidGrant, "The device code is not recognized");

            case { ClientId: var clientId } when clientId != clientInfo.ClientId:
                return new OidcError(ErrorCodes.InvalidGrant, "The device code was issued to another client");

            // A fixed lifetime (RFC 8628 section 3.2) that polling cannot extend, judged by the same predicate as the
            // verification, approval and denial paths.
            case { } when !deviceRequest.HasLifetimeLeft(now, out _):
                await storage.RemoveAsync(tenant, deviceCode);
                return new OidcError(ErrorCodes.ExpiredToken, "The device code has expired");

            case { Status: DeviceAuthorizationStatus.Authorized, AuthorizedGrant: { } authorizedGrant }:

                return await _redeemer.RedeemAsync(
                    tenant, deviceCode, clientInfo, deviceRequest, authorizedGrant, cancellationToken);

            // Only a host writing the record can leave Authorized without a grant; removed like an expired one, logged at
            // Error and answered invalid_grant (RFC 6749 section 5.2).
            case { Status: DeviceAuthorizationStatus.Authorized }:

                LogAuthorizedRecordCarriesNoGrant(clientInfo.ClientId);
                await storage.RemoveAsync(tenant, deviceCode);

                return new OidcError(
                    ErrorCodes.InvalidGrant,
                    "The device authorization cannot be redeemed");

            case { Status: DeviceAuthorizationStatus.Pending }:

                // The instant lives in a key of its own, so noting it cannot write anything the
                // approval owns. Absence means the client may ask now.
                var pollKey = keyFactory.DeviceAuthorizationNextPollKey(tenant, deviceCode);
                var nextPollAt = await pollSchedule.TryGetNextPollAtAsync(pollKey);
                var asked = nextPollAt is { } earliest && now < earliest;

                // Read again so the answer is current; nothing on this path writes the record.
                if (await storage.TryGetByDeviceCodeAsync(tenant, deviceCode) is
                    { Status: not DeviceAuthorizationStatus.Pending } advanced)
                {
                    return await DecideAsync(tenant, deviceCode, clientInfo, advanced, now, cancellationToken);
                }

                // Asking early pushes the instant further out, our enforcement of the RFC 8628 section 3.5 slowdown, which
                // binds the client only; the code's expiry bounds it.
                var pushedTo = (asked ? nextPollAt!.Value : now) + pollingInterval;
                await pollSchedule.SetNextPollAtAsync(
                    pollKey,
                    pushedTo < deviceRequest.ExpiresAt ? pushedTo : deviceRequest.ExpiresAt,
                    deviceRequest.ExpiresAt - now);

                return asked
                    ? new OidcError(
                        ErrorCodes.SlowDown,
                        "Polling too frequently. Increase the interval between requests.")
                    : new OidcError(
                        ErrorCodes.AuthorizationPending,
                        "The authorization request is still pending. The user has not yet completed authorization.");

            case { Status: DeviceAuthorizationStatus.Denied }:
                await storage.RemoveAsync(tenant, deviceCode);
                return new OidcError(
                    ErrorCodes.AccessDenied,
                    "The user denied the authorization request.");

            default:
                throw new InvalidOperationException(
                    $"Unexpected device authorization status: {deviceRequest.Status}");
        }
    }

}
