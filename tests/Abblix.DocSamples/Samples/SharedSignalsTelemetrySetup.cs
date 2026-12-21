// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Telemetry;
using Microsoft.Extensions.DependencyInjection;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Abblix.DocSamples.Samples;

internal static class SharedSignalsTelemetrySetupSample
{
    internal static void Configure(IServiceCollection services)
    {
        // <sample>
        services.AddOpenTelemetry()
            .WithTracing(tracing => tracing.AddAspNetCoreInstrumentation().AddSource(SharedSignalsTelemetry.SourceName))
            .WithMetrics(metrics => metrics.AddMeter(SharedSignalsTelemetry.SourceName));
        // </sample>
    }
}
