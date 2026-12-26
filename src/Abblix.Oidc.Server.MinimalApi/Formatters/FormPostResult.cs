// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Delivers authorization-response parameters via the OAuth 2.0 Form Post Response Mode: a self-submitting HTML form
/// whose hidden inputs carry the parameters, auto-submitted to the client's redirect URI on load, with a manual
/// submit fallback when scripting is disabled.
/// </summary>
internal sealed class FormPostResult(IParametersProvider parametersProvider, object payload, Uri action) : IResult
{
    public Task ExecuteAsync(HttpContext httpContext)
    {
        var response = httpContext.Response;
        response.ContentType = "text/html; charset=utf-8";

        return FormPostPage.WriteAsync(response.Body, Encoding.UTF8, action, parametersProvider.GetParameters(payload));
    }
}
