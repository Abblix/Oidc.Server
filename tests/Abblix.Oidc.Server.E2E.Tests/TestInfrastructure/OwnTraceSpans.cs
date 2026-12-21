// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using System.Diagnostics;
using OpenTelemetry;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// A tracer provider listens to a source by name across the process, so spans of tests running alongside are left out.
public sealed class OwnTraceSpans(ActivityTraceId trace) : BaseProcessor<Activity>
{
    private readonly ConcurrentQueue<Activity> _spans = new();

    public IReadOnlyList<Activity> Spans => _spans.ToArray();

    public override void OnEnd(Activity data)
    {
        if (data.TraceId == trace)
            _spans.Enqueue(data);
    }
}
