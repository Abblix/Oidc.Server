// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Tests.Shared;
using StackExchange.Redis;
using Testcontainers.Redis;
using Xunit;

[assembly: AssemblyFixture(typeof(RedisFixture))]

namespace Abblix.Tests.Shared;

// A real server: stand-ins differ in scripting, WATCH and transactions. Every test in the process shares it, so
// each writes under keys of its own and never empties the server, since classes run in parallel.
public sealed class RedisFixture : IDisposable
{
    // The Redis version deployments run, pinned by digest so a retagged image cannot change what is measured.
    private const string Image =
        "redis:8.12.0-alpine@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483";

    private readonly Lock _gate = new();
    private RedisContainer? _container;
    private ConnectionMultiplexer? _connection;

    public ConnectionMultiplexer Connection
    {
        get
        {
            lock (_gate)
                return _connection ??= Connect(StartedContainer());
        }
    }

    // Commands sharing one multiplexer do not interleave with its transactions, so a two-replica test opens
    // a connection of its own.
    public ConnectionMultiplexer CreateConnection()
    {
        RedisContainer container;
        lock (_gate)
            container = StartedContainer();

        return Connect(container);
    }

    public void Dispose()
    {
        _connection?.Dispose();
        _container?.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    // Started on first use, under the gate: most tests of a project linking this file need no Redis at all.
    private RedisContainer StartedContainer()
    {
        if (_container is not null)
            return _container;

        // A container whose start failed is left to the Testcontainers reaper: removing it here would call Docker
        // again in the same stall, under the gate, and a failure of that call would hide why the start failed
        var container = new RedisBuilder(Image).Build();
        container.StartAsync().GetAwaiter().GetResult();
        return _container = container;
    }

    private static ConnectionMultiplexer Connect(RedisContainer container)
        => ConnectionMultiplexer.Connect(container.GetConnectionString());
}
