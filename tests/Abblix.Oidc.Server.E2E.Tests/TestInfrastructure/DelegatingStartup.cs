// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// A Startup class, for a host built without the minimal hosting model
internal sealed class DelegatingStartup(Action<IServiceCollection> configureServices, Action<IApplicationBuilder> configure)
{
    public void ConfigureServices(IServiceCollection services) => configureServices(services);

    public void Configure(IApplicationBuilder app) => configure(app);
}
