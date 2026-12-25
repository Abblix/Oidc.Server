// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Conformance.TestHost;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.Mvc.Conformance.TestHost;
using Abblix.Oidc.Server.Mvc.Formatters.Interfaces;

var builder = WebApplication.CreateBuilder(args);

await ConformanceHost.ConfigureAsync(builder, options => builder.Services.AddOidcServices(options));
builder.Services.Decorate<IEndSessionResponseFormatter, MvcEndSessionPages>();

var app = builder.Build();

app.UseRouting();
app.UseCors();
app.UseAuthorization();
app.MapControllers();
app.MapConformancePages();

await app.RunAsync();
