// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using CoreResponse = Abblix.Oidc.Server.Model.DeviceAuthorizationResponse;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Handles the formatting of responses for device authorization requests (RFC 8628): the device-code response on
/// success, as the endpoint's processor completed it, or the OAuth error on failure.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
internal sealed class DeviceAuthorizationResponseFormatter<TResult>(IResultFactory<TResult> results, ITenantAccessor tenantAccessor)
    : IDeviceAuthorizationResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Formats a device authorization response into an HTTP response.
    /// </summary>
    public Task<TResult> FormatResponseAsync(
        DeviceAuthorizationRequest request,
        Result<CoreResponse, OidcError> response)
    {
        return Task.FromResult(response.Match(
            onSuccess: success => results.Object(success),
            // RFC 8628 section 3.2: errors are answered as at the token endpoint (RFC 6749 section 5.2), through its
            // policy, Basic challenge included.
            onFailure: error => results.Format(
                error,
                StatusCodes.Status400BadRequest,
                tenantAccessor.CurrentTenant().IssuerAsWritten())));
    }
}
