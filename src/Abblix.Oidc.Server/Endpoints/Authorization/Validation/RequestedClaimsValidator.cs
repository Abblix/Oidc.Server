// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.Authorization.Validation;

/// <summary>
/// Refuses a <c>claims</c> request asking a claim to have a value that cannot be stored with the request.
/// </summary>
/// <remarks>
/// Runs before the validators that read the claims whose own description imposes a condition, and after those that
/// decide where a refusal goes (RFC 6749 section 4.1.2.1).
/// </remarks>
internal sealed class RequestedClaimsValidator : SyncAuthorizationContextValidatorBase
{
    /// <inheritdoc />
    protected override AuthorizationRequestValidationError? Validate(TenantDefinition tenant, AuthorizationValidationContext context)
        => context.Request.Claims.AsksForAValueThatCannotBeKept()
            ? context.InvalidRequest(RequestedClaimsExtensions.ValueThatCannotBeKept)
            : null;
}
