// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// Redeems an approved device authorization: judges the grant it carries against what the device authorization
/// request asked for, and hands it on with the device code to claim once tokens are issued for it.
/// </summary>
/// <param name="logger">Records a refusal the client learns nothing from.</param>
/// <param name="storage">Holds the device authorization the code names.</param>
/// <param name="authorizationDetailsPolicy">Asks the per-type validators whether the grant's authorization_details
/// are still acceptable.</param>
internal sealed partial class DeviceGrantRedeemer(
    ILogger logger,
    IDeviceAuthorizationStorage storage,
    IAuthorizationDetailsPolicy authorizationDetailsPolicy)
{
    /// <summary>
    /// The grant <paramref name="deviceRequest"/> was approved with, or the refusal of it.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="deviceCode">The device code being redeemed.</param>
    /// <param name="clientInfo">The client redeeming it.</param>
    /// <param name="deviceRequest">The approved device authorization, as read for this poll.</param>
    /// <param name="authorizedGrant">The grant it was approved with.</param>
    /// <param name="cancellationToken">Abandons the judgement when the caller stops waiting.</param>
    public async Task<Result<AuthorizedGrant, OidcError>> RedeemAsync(
        TenantDefinition tenant,
        [Credential] string deviceCode,
        ClientInfo clientInfo,
        DeviceAuthorizationRequest deviceRequest,
        AuthorizedGrant authorizedGrant,
        CancellationToken cancellationToken)
    {
        // Judged again, as a host can widen the grant in storage after approval; this catches a host that forgot, not
        // one that lies. Deliberately the same computation as at approval, so the two cannot disagree.
        if (GrantedAuthorizationDetails.EscapedTypes(deviceRequest, authorizedGrant) is
            { Length: > 0 } escaped)
        {
            LogGrantedAuthorizationDetailsExceedTheRequest(
                clientInfo.ClientId, string.Join(", ", escaped));

            // access_denied ends the flow (RFC 8628 section 3.5), so the record goes as a denied one does
            await storage.RemoveAsync(tenant, deviceCode);
            return new OidcError(
                ErrorCodes.AccessDenied,
                "The grant carries authorization_details the device authorization request "
                + "did not ask for");
        }

        // Content added within a requested type (RFC 9396 section 6.1) is the type validator's to judge, on a copy.
        if (await authorizationDetailsPolicy.RefuseAsync(
                tenant,
                authorizedGrant,
                deviceRequest.AuthorizationDetails,
                clientInfo,
                cancellationToken) is { } refusal)
        {
            // The reason goes to the log and a fixed string to the client.
            LogGrantedAuthorizationDetailsRefused(clientInfo.ClientId, refusal.Reason);
            await storage.RemoveAsync(tenant, deviceCode);
            return refusal.Error;
        }

        // The device code is claimed once tokens are issued, so a refusal its client can correct - a
        // resource outside the grant - leaves it for the corrected poll.
        return authorizedGrant with
        {
            Redemption = new DeviceCodeRedemption(storage, deviceCode, deviceRequest.UserCode),
        };
    }
}
