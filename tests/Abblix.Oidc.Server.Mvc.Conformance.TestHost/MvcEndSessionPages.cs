// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Conformance.TestHost;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Mvc.Formatters.Interfaces;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;
using EndSessionRequest = Abblix.Oidc.Server.Model.EndSessionRequest;

namespace Abblix.Oidc.Server.Mvc.Conformance.TestHost;

public sealed class MvcEndSessionPages(
    IEndSessionResponseFormatter inner,
    EndSessionPages pages) : IEndSessionResponseFormatter
{
    public async Task<ActionResult> FormatResponseAsync(
        EndSessionRequest request, Result<EndSessionSuccess, OidcError> response)
        => pages.For(request, response) is { } page
            ? new ContentResult { Content = page, ContentType = "text/html" }
            : await inner.FormatResponseAsync(request, response);
}
