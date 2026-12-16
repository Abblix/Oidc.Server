// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DocSamples.Stubs;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.DocSamples.Samples;

internal static class BackChannelHandlerSample
{
    internal static void Configure(IServiceCollection services)
    {
        // <sample>
        services.AddScoped<IUserDeviceAuthenticationHandler, MyDeviceAuthHandler>();
        services.AddBackChannelAuthentication();
        // </sample>
    }
}
