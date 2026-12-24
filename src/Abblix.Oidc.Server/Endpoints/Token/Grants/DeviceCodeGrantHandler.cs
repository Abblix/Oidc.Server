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
/// <param name="authorizationDetailsPolicy">Asks the per-type validators whether the grant's
/// authorization_details are still acceptable, which is the only comparison that can see inside an
/// entry.</param>
/// <param name="timeProvider">Provides access to the current time.</param>
/// <param name="options">Configuration options containing polling interval settings.</param>
/// <param name="pollSchedule">Holds the instant before which this code's client is told to slow down. A derived handler
/// that passes none sets its clients no pace.</param>
/// <param name="keyFactory">Names the key that instant lives under, and is passed together with it.</param>
public partial class DeviceCodeGrantHandler(
    ILogger<DeviceCodeGrantHandler> logger,
    IDeviceAuthorizationStorage storage,
    IAuthorizationDetailsPolicy authorizationDetailsPolicy,
    TimeProvider timeProvider,
    IOptions<OidcOptions> options,
    IPollScheduleStore? pollSchedule = null,
    IEntityStorageKeyFactory? keyFactory = null) : IAuthorizationGrantHandler
{
    private readonly DeviceGrantRedeemer _redeemer = new(logger, storage, authorizationDetailsPolicy);

    /// <inheritdoc />
    public IEnumerable<string> GrantTypesSupported
    {
        get { yield return GrantTypes.DeviceAuthorization; }
    }

    /// <inheritdoc />
    public async Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(
        TokenRequest request,
        ClientInfo clientInfo,
    CancellationToken cancellationToken)
    {
        // RFC 6749 section 5.2: a missing required parameter is the caller's protocol error (invalid_request),
        // not a server fault - the previous throw-on-access surfaced it as HTTP 500.
        if (!request.DeviceCode.HasValue())
        {
            return ErrorFactory.MissingParameter(TokenRequest.Parameters.DeviceCode);
        }

        var deviceRequest = await storage.TryGetByDeviceCodeAsync(request.DeviceCode);

        // A single clock read shared by the expiry gate and the lifetime of the poll schedule, so that lifetime is
        // positive (RFC 8628 section 3.2)
        var now = timeProvider.GetUtcNow();

        return await DecideAsync(request.DeviceCode, clientInfo, deviceRequest, now, cancellationToken);
    }

    /// <summary>
    /// Decides the answer from one reading of the stored request.
    /// </summary>
    /// <remarks>
    /// Apart from the entry point because the pending arm reads the record once more and decides again on
    /// what it finds: the user's approval can land between the first read and the answer, and a poll that
    /// says "still pending" while the record says otherwise costs the user a whole polling interval with the
    /// device in front of them. The second decision is reached only for a record that is no longer pending,
    /// so it cannot enter the arm that reads again.
    /// </remarks>
    /// <param name="deviceCode">The device code being redeemed, already known to be present.</param>
    /// <param name="clientInfo">The client the answer goes to.</param>
    /// <param name="deviceRequest">What the store held when it was read, or null when it held nothing.</param>
    /// <param name="now">The one clock reading this answer is decided on.</param>
    /// <param name="cancellationToken">Abandons the decision when the caller stops waiting.</param>
    private async Task<Result<AuthorizedGrant, OidcError>> DecideAsync(
        string deviceCode,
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
            // Device code not found or expired
            case null:
                return new OidcError(ErrorCodes.ExpiredToken, "The device code has expired");

            // Device code belongs to different client
            case { ClientId: var clientId } when clientId != clientInfo.ClientId:
                return new OidcError(ErrorCodes.InvalidGrant, "The device code was issued to another client");

            // Code has reached its fixed RFC 8628 section 3.2 lifetime - reject and clean up.
            //
            // The same predicate the record answers for the verification, approval and denial paths, so
            // the token endpoint and those three cannot disagree about the instant a device code stops
            // being usable - one expression rather than two comparisons kept in step by hand.
            case { } when !deviceRequest.HasLifetimeLeft(now, out _):
                await storage.RemoveAsync(deviceCode);
                return new OidcError(ErrorCodes.ExpiredToken, "The device code has expired");

            // User has authorized the device - return the authorized grant
            case { Status: DeviceAuthorizationStatus.Authorized, AuthorizedGrant: { } authorizedGrant }:

                return await _redeemer.RedeemAsync(
                    deviceCode, clientInfo, deviceRequest, authorizedGrant, cancellationToken);

            // Authorized, and nothing to issue from. Reached only when the grant is missing, because the
            // arm above binds it - and nothing in this library writes such a record: approval sets the
            // grant beside the status. Both members are public and settable on a record any host can read
            // back through the public storage interface, so writing the two apart takes one line.
            //
            // What it used to reach was the default arm, which threw naming the STATUS: "Unexpected device
            // authorization status: Authorized", about a status this switch plainly handles. The client
            // got HTTP 500 and an operator got a sentence pointing at a state machine that is not the
            // problem.
            //
            // Nothing can ever be issued from such a record, so it is removed as an expired one is, and a retry
            // answers as for a code the storage does not hold. That makes this log line the only account of it,
            // which is why it names the missing member rather than the status, and why it sits at Error. Keeping
            // the record for an operator to inspect would answer every poll until its expiry with this line again.
            //
            // invalid_grant rather than one of the device-specific codes: section 3.5 admits the errors of
            // RFC 6749 section 5.2 alongside its own four, and this is a grant that cannot be used rather
            // than one the end user denied or one that ran out of time.
            case { Status: DeviceAuthorizationStatus.Authorized }:

                LogAuthorizedRecordCarriesNoGrant(clientInfo.ClientId);
                await storage.RemoveAsync(deviceCode);

                return new OidcError(
                    ErrorCodes.InvalidGrant,
                    "The device authorization cannot be redeemed");

            // Authorization still pending
            case { Status: DeviceAuthorizationStatus.Pending }:

                var pollKey = keyFactory?.DeviceAuthorizationNextPollKey(deviceCode);
                var nextPollAt = pollSchedule != null && pollKey != null
                    ? await pollSchedule.TryGetNextPollAtAsync(pollKey) ?? deviceRequest.NextPollAt
                    : deviceRequest.NextPollAt;

                var asked = nextPollAt is { } earliest && now < earliest;

                // Read again so the answer is current; nothing on this path writes the record.
                if (await storage.TryGetByDeviceCodeAsync(deviceCode) is
                    { Status: not DeviceAuthorizationStatus.Pending } advanced)
                {
                    return await DecideAsync(deviceCode, clientInfo, advanced, now, cancellationToken);
                }

                // Asking early pushes the instant further out, our enforcement of the RFC 8628 section 3.5 slowdown,
                // which binds the client only; the code's expiry bounds it.
                if (pollSchedule != null && pollKey != null)
                {
                    var pushedTo = (asked ? nextPollAt!.Value : now) + pollingInterval;
                    await pollSchedule.SetNextPollAtAsync(
                        pollKey,
                        pushedTo < deviceRequest.ExpiresAt ? pushedTo : deviceRequest.ExpiresAt,
                        deviceRequest.ExpiresAt - now);
                }

                return asked
                    ? new OidcError(
                        ErrorCodes.SlowDown,
                        "Polling too frequently. Increase the interval between requests.")
                    : new OidcError(
                        ErrorCodes.AuthorizationPending,
                        "The authorization request is still pending. The user has not yet completed authorization.");

            // User denied the request
            case { Status: DeviceAuthorizationStatus.Denied }:
                await storage.RemoveAsync(deviceCode);
                return new OidcError(
                    ErrorCodes.AccessDenied,
                    "The user denied the authorization request.");

            default:
                throw new InvalidOperationException(
                    $"Unexpected device authorization status: {deviceRequest.Status}");
        }
    }
}
