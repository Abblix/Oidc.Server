// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// The exception and the named values are kept too: a sink renders each, and a store's fault often quotes the key it
// failed on, which an assertion reading only the message would miss
internal sealed record LogRecord(
    LogLevel Level,
    EventId EventId,
    string Message,
    Exception? Exception = null,
    IReadOnlyList<KeyValuePair<string, object?>>? State = null)
{
    // The name a structured sink writes, which the formatted message cannot tell from the same text in another field
    public object? Value(string name)
        => State?.FirstOrDefault(pair => pair.Key == name).Value;
}

// A decision reported rather than returned, like a refused license limit, is observable only as a log record
internal sealed class RecordingLoggerFactory : ILoggerFactory
{
    public List<LogRecord> Entries { get; } = [];

    public ILogger CreateLogger(string categoryName) => new RecordingLogger(Entries);

    public void AddProvider(ILoggerProvider provider)
    {
    }

    public void Dispose()
    {
    }

    private sealed class RecordingLogger(List<LogRecord> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
            => entries.Add(
                new LogRecord(
                    logLevel,
                    eventId,
                    formatter(state, exception),
                    exception,
                    state as IReadOnlyList<KeyValuePair<string, object?>>));
    }
}
