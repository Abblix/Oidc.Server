// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using EndpointResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;

using Abblix.Oidc.Server.AspNetCore.Formatters;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Builds the OpenID Connect discovery document by enriching the core metadata with endpoint URLs, each the path
/// <see cref="IOidcEndpointResolver"/> resolves the endpoint at on the tenant's issuer authority, taken from
/// <see cref="TenantEndpointAddresses.Published"/>, then returns it as a JSON <see cref="IResult"/>.
/// </summary>
public class ConfigurationResponseFormatter : IConfigurationResponseFormatter<IResult>
{
    private readonly ConfigurationResponseFormatter<IResult> _shared;

    /// <summary>
    /// Builds the formatter over the request it answers.
    /// </summary>
    /// <param name="options">The server options naming the enabled endpoints and the discovery settings.</param>
    /// <param name="httpContextAccessor">The request, whose services hold the endpoint resolver.</param>
    /// <param name="linkGenerator">Not read.</param>
    /// <param name="signedMetadataProvider">Signs the document when signed metadata is enabled.</param>
    /// <param name="tenantAccessor">The tenant the document describes.</param>
    public ConfigurationResponseFormatter(
        IOptionsSnapshot<OidcOptions> options,
        IHttpContextAccessor httpContextAccessor,
        LinkGenerator linkGenerator,
        ISignedMetadataProvider signedMetadataProvider,
        ITenantAccessor tenantAccessor)
    {
        // linkGenerator is kept so the shipped constructor stays as it is; paths come from the endpoint resolver
        _shared = new ConfigurationResponseFormatter<IResult>(
            HttpResultFactory.Instance,
            options,
            endpoint => Resolve(httpContextAccessor, endpoint),
            signedMetadataProvider,
            tenantAccessor);
    }

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(EndpointResponse response) => _shared.FormatResponseAsync(response);

    /// <summary>
    /// The path the endpoint resolver answers, the one the JWT bearer grant and client authentication read.
    /// </summary>
    /// <remarks>
    /// The resolver is the request's own, since it is scoped.
    /// </remarks>
    private static Uri? Resolve(IHttpContextAccessor httpContextAccessor, OidcEndpoints endpoint)
        => httpContextAccessor.HttpContext.NotNull(nameof(HttpContext))
            .RequestServices.GetRequiredService<IOidcEndpointResolver>()
            .Resolve(endpoint);
}
