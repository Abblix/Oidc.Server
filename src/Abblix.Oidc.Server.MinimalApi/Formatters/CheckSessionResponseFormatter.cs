// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Endpoints.CheckSession.Interfaces;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Produces the check-session iframe document, generating a per-request CSP nonce to protect the inline script.
/// </summary>
public class CheckSessionResponseFormatter : ICheckSessionResponseFormatter<IResult>
{
    private readonly CheckSessionResponseFormatter<IResult> _shared = new(HttpResultFactory.Instance);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(CheckSessionResponse response)
        => _shared.FormatResponseAsync(response);
}
