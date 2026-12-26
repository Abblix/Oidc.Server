// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Endpoints.CheckSession.Interfaces;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Provides a response formatter for Check Session frames, generating a per-request CSP nonce
/// to protect the inline script from XSS attacks.
/// </summary>
public class CheckSessionResponseFormatter : ICheckSessionResponseFormatter<ActionResult>
{
    private readonly CheckSessionResponseFormatter<ActionResult> _shared = new(ActionResultFactory.Instance);

    /// <summary>
    /// Formats a response for a Check Session frame asynchronously.
    /// </summary>
    /// <param name="response">The Check Session response containing HTML content.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation,
    /// with the formatted response as an <see cref="ActionResult"/>.</returns>
    public Task<ActionResult> FormatResponseAsync(CheckSessionResponse response)
        => _shared.FormatResponseAsync(response);
}
