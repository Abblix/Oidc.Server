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
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages.Proto.Mappers;
using Abblix.Utils;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// The authenticated backchannel authentication request a grant was read from, consumed once tokens are issued for
/// it, and refused when the grant consumed is not the one read.
/// </summary>
/// <remarks>
/// Between the read and the removal a host - writing to that same storage through the public seam - can replace what
/// is stored, which is the ordinary shape of a retried or corrected completion rather than an attack. The tokens were
/// issued from the grant as read, so they are handed over only when that is the grant consumed: approving one grant
/// and handing over another is the failure this comparison exists to prevent (OpenID Connect Core 1.0 section
/// 3.1.2.2).
/// </remarks>
/// <param name="processor">The processor of the client's delivery mode, which consumes the request.</param>
/// <param name="authenticationRequestId">The authentication request being redeemed.</param>
/// <param name="request">The request as read, which the processor consumes.</param>
/// <param name="grant">The grant the tokens are issued from, held in the form the storage keeps from the moment this
/// redemption is built: a storage handing out the instance it holds lets a host change that instance in place.</param>
internal sealed class BackChannelRequestRedemption(
    IBackChannelGrantProcessor processor,
    [Credential] string authenticationRequestId,
    StoredRequest request,
    AuthorizedGrant grant) : ISingleUseRedemption
{
    private readonly Features.Storages.Proto.AuthorizedGrant _issuedFrom = grant.ToProto();

    /// <inheritdoc />
    public async Task<OidcError?> SpendAsync(TenantDefinition tenant, ClientInfo clientInfo)
    {
        var result = await processor.ProcessAuthenticatedRequestAsync(tenant, authenticationRequestId, request);
        if (result.TryGetFailure(out var error))
            return error;

        // Every member the storage keeps, compared in the form it keeps them
        if (result.GetSuccess().ToProto().Equals(_issuedFrom))
            return null;

        return new OidcError(ErrorCodes.InvalidGrant, "The authentication request changed while it was redeemed");
    }
}
