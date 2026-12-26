// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using EndpointResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Formats OpenID Connect configuration responses by enriching them with resolved MVC endpoint URLs.
/// </summary>
public class ConfigurationResponseFormatter(
    IOptionsSnapshot<OidcOptions> options,
    IOidcEndpointResolver endpointResolver,
    ISignedMetadataProvider signedMetadataProvider,
    ITenantAccessor tenantAccessor) : IConfigurationResponseFormatter<ActionResult>
{
    private readonly ConfigurationResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        options,
        endpointResolver.Resolve,
        signedMetadataProvider,
        tenantAccessor);

    /// <summary>
    /// Formats the configuration response by mapping metadata and adding endpoint URLs.
    /// </summary>
    /// <param name="response">Framework-agnostic configuration response with metadata.</param>
    /// <returns>An action result with the MVC-enriched configuration response including URLs.</returns>
    public Task<ActionResult> FormatResponseAsync(EndpointResponse response)
        => _shared.FormatResponseAsync(response);
}
