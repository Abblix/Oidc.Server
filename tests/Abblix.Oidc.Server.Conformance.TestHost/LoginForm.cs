// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Conformance.TestHost;

public sealed record LoginForm(
    [FromForm(Name = "email")] string Email,
    [FromForm(Name = "password")] string Password,
    [FromForm(Name = "requestUri")] string RequestUri,
    [FromForm(Name = "action")] string? Action);
