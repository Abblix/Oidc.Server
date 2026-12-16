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
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;

namespace Abblix.DocSamples.Samples;

// One copy backs the README.md quick-start and the Minimal API package's, so an edit to one goes to both.
internal static class ReadmeQuickstartSample
{
    internal static void Configure(string[] args)
    {
        // <sample>
        var builder = WebApplication.CreateBuilder(args);

        // Grants every client everything it asks for, which suits only clients of your own;
        // to ask the end user for consent, register your own IUserConsentsProvider instead
        builder.Services.AddConsentGrantedForEveryClient();

        // Turn your ASP.NET Core app into an OpenID Connect provider serving one issuer
        builder.Services.AddOidcServices(options => options.Tenants.Add(new TenantDefinition
        {
            Id = "main",
            // The address the app is served on, written into every token it issues.
            // Set it as "Issuer" in appsettings.json or any other configuration source
            Issuer = new Uri(builder.Configuration["Issuer"]
                ?? throw new InvalidOperationException("Set Issuer to the address the app is served on")),
            LoginUri = new Uri("/Auth/Login", UriKind.Relative),
            SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        }));

        var app = builder.Build();

        app.UseCors();
        app.MapOidcEndpoints();
        app.Run();
        // </sample>
    }
}
