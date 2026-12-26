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
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using CoreModel = Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Handles the formatting of authorization responses in compliance with OpenID Connect and OAuth 2.0 protocols.
/// Protocol-level decisions (parameter assembly, iss/scope gating, JARM packing) are made upstream by the core
/// response encoder; this formatter maps the encoded response onto the MVC wire DTO and delivers it to the
/// client's redirect URI via query, fragment or form_post - for both successful and error responses.
/// </summary>
/// <param name="options">Provides the request-uri parameter name used when redirecting the user agent to the
/// authorization server's own UI, and how long the stored request lasts.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
/// <param name="authorizationRequestStorage">Stores the pending authorization request when redirecting to an
/// interaction page, returning the request_uri that links back to it.</param>
/// <param name="sessionManagementService">Supplies the OIDC Session Management cookie appended to a successful
/// authentication response.</param>
/// <param name="uriResolver">Resolves relative interaction URIs to absolute ones for redirection.</param>
/// <param name="parametersProvider">Flattens the MVC wire DTO into name/value pairs for delivery.</param>
public class AuthorizationResponseFormatter(
    IOptions<OidcOptions> options,
    ITenantAccessor tenantAccessor,
    IAuthorizationRequestStorage authorizationRequestStorage,
    ISessionManagementService sessionManagementService,
    IUriResolver uriResolver,
    IParametersProvider parametersProvider) : IAuthorizationResponseFormatter<ActionResult>
{
    private readonly AuthorizationResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        options,
        tenantAccessor,
        authorizationRequestStorage,
        sessionManagementService,
        uriResolver.ResolvePage,
        parametersProvider);

    /// <summary>
    /// Formats an authorization response based on the specified request and response model asynchronously.
    /// It handles various outcomes such as redirections for additional user interactions and successful authentication,
    /// adapting the response according to the OpenID Connect and OAuth 2.0 specifications.
    /// </summary>
    /// <param name="request">The authorization request containing details about the initial request from the client.
    /// </param>
    /// <param name="response">The authorization response model to format.</param>
    /// <returns>A task that returns an <see cref="ActionResult"/>
    /// that can be returned by an ASP.NET Core controller.</returns>
    public Task<ActionResult> FormatResponseAsync(
        CoreModel.AuthorizationRequest request,
        Endpoints.Authorization.Interfaces.AuthorizationResponse response)
        => _shared.FormatResponseAsync(request, response);
}
