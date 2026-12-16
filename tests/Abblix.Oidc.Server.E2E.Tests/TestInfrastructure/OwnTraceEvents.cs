// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections;
using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Logs;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// Records are copied as each ends, since the logging bridge reuses a record once its processors have seen it.
public sealed class OwnTraceEvents(ActivityTraceId trace) : BaseProcessor<LogRecord>
{
    private readonly ConcurrentQueue<Event> _events = new();

    // Each attribute as the text a sink writes: list items joined by a space, an absent one null
    public sealed record Event(int EventId, LogLevel Level, IReadOnlyDictionary<string, string?> Attributes);

    public IReadOnlyList<Event> Events => _events.ToArray();

    public Event[] Of(int eventId) => Events.Where(record => record.EventId == eventId).ToArray();

    public override void OnEnd(LogRecord data)
    {
        if (data.TraceId != trace)
            return;

        var attributes = (data.Attributes ?? []).ToDictionary(
            pair => pair.Key,
            pair => pair.Value is IEnumerable list and not string
                ? string.Join(' ', list.Cast<object?>().Select(item => item?.ToString()))
                : pair.Value?.ToString());

        _events.Enqueue(new Event(data.EventId.Id, data.LogLevel, attributes));
    }
}
