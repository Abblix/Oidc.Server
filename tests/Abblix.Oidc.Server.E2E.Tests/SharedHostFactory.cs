// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Abblix.Oidc.Server.E2E.Tests;

public abstract class SharedHostFactory<TEntryPoint> : WebApplicationFactory<TEntryPoint>
    where TEntryPoint : class
{
    // WebApplicationFactory records each client and host variant in an unlocked list: parallel callers growing it can
    // leave an empty slot, which disposing the factory then throws on.
    private readonly Lock _handouts = new();

    public new HttpClient CreateClient(WebApplicationFactoryClientOptions options)
    {
        lock (_handouts)
            return base.CreateClient(options);
    }

    public new WebApplicationFactory<TEntryPoint> WithWebHostBuilder(Action<IWebHostBuilder> configuration)
    {
        lock (_handouts)
            return base.WithWebHostBuilder(configuration);
    }
}
