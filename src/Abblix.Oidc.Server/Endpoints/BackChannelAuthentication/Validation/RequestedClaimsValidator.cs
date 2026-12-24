// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Refuses a <c>claims</c> request asking a claim to have a value that cannot be stored with the request, as
/// the authorization endpoint does.
/// </summary>
internal sealed class RequestedClaimsValidator : IBackChannelAuthenticationContextValidator
{
    /// <inheritdoc />
    public Task<OidcError?> ValidateAsync(TenantDefinition tenant, BackChannelAuthenticationValidationContext context)
        => Task.FromResult(context.Request.Claims.AsksForAValueThatCannotBeKept()
            ? new OidcError(ErrorCodes.InvalidRequest, RequestedClaimsExtensions.ValueThatCannotBeKept)
            : null);
}
