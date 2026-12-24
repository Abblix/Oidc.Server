// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Oidc.Server.Mvc.Formatters.Interfaces;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using CoreResponse = Abblix.Oidc.Server.Model.DeviceAuthorizationResponse;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Handles the formatting of responses for device authorization requests (RFC 8628).
/// This class ensures that the appropriate HTTP responses are generated, including
/// verification URIs and formatted user codes.
/// </summary>
/// <param name="options">Configuration options containing device authorization settings.</param>
/// <param name="issuerProvider">Supplies the issuer used as the realm on client-authentication challenges.</param>
[method: ActivatorUtilitiesConstructor]
public class DeviceAuthorizationResponseFormatter(
    IOptions<OidcOptions> options,
    IIssuerProvider? issuerProvider) : IDeviceAuthorizationResponseFormatter
{
    /// <summary>
    /// Creates a formatter whose client-authentication challenges name no realm.
    /// </summary>
    /// <param name="options">Configuration options containing device authorization settings.</param>
    public DeviceAuthorizationResponseFormatter(IOptions<OidcOptions> options) : this(options, null)
    {
    }

    /// <summary>
    /// Formats a device authorization response into an HTTP response.
    /// </summary>
    public Task<ActionResult> FormatResponseAsync(
        DeviceAuthorizationRequest request,
        Result<CoreResponse, OidcError> response)
    {
        return Task.FromResult(response.Match<ActionResult>(
            onSuccess: success =>
            {
                var deviceAuthOptions = options.Value.DeviceAuthorization
                    .NotNull(nameof(OidcOptions.DeviceAuthorization));

                var deviceResponse = new CoreResponse
                {
                    DeviceCode = success.DeviceCode,
                    UserCode = success.UserCode,
                    VerificationUri = deviceAuthOptions.VerificationUri,
                    // RFC 8628 §3.2: verification_uri_complete lets capable devices render a
                    // direct link / QR code so the user skips typing the code. The field was
                    // declared on the wire model but never populated.
                    VerificationUriComplete = new Uri(
                        deviceAuthOptions.VerificationUri.AddToQuery(
                            [(CoreResponse.Parameters.UserCode, success.UserCode)])),
                    ExpiresIn = deviceAuthOptions.CodeLifetime,
                    Interval = deviceAuthOptions.PollingInterval,
                };

                return new OkObjectResult(deviceResponse);
            },
            // RFC 8628 section 3.2: an error is answered "in the same way as the token endpoint specified in
            // Section 5.2 of [RFC6749]", so through the token endpoint's own policy (invalid_client -> 401).
            onFailure: error => error.Format(StatusCodes.Status400BadRequest, issuerProvider?.GetIssuer())));
    }
}
