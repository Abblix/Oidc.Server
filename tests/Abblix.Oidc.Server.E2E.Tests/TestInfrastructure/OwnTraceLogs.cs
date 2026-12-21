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
using OpenTelemetry.Logs;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// Records are copied as each ends, since the logging bridge reuses a record once its processors have seen it.
public sealed class OwnTraceLogs(ActivityTraceId trace) : BaseProcessor<LogRecord>
{
    private readonly ConcurrentQueue<(ActivitySpanId SpanId, KeyValuePair<string, object?>[] Attributes)> _records = new();

    public IReadOnlyList<(ActivitySpanId SpanId, KeyValuePair<string, object?>[] Attributes)> Records => _records.ToArray();

    public override void OnEnd(LogRecord data)
    {
        if (data.TraceId == trace)
            _records.Enqueue((data.SpanId, data.Attributes?.ToArray() ?? []));
    }
}
