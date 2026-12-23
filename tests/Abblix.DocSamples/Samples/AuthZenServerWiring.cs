// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

// <ambient>
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
// </ambient>
using Abblix.AuthZen.Server;

namespace Abblix.DocSamples.Samples;

internal static class AuthZenServerWiringSample
{
    internal static void Configure(string[] args)
    {
        // <sample>
        var builder = WebApplication.CreateBuilder(args);

        // Add the authentication your enforcement points use, such as bearer tokens
        builder.Services.AddAuthorization();
        builder.Services.AddAuthZen<DocumentPolicy>()
            .Configure(options => options.PolicyDecisionPoint = "https://pdp.example.com");

        // Each search is served only when it is registered
        builder.Services.AddAuthZenResourceSearch<DocumentPolicy>();
        builder.Services.AddAuthZenActionSearch<DocumentPolicy>();

        var app = builder.Build();

        app.UseAuthZenRequestId();
        app.MapAuthZenEndpoints().RequireAuthorization();
        app.MapAuthZenMetadata().AllowAnonymous();

        app.Run();
        // </sample>
    }
}
