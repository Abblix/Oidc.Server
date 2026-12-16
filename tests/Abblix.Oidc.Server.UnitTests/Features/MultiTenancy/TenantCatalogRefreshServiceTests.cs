// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;


namespace Abblix.Oidc.Server.UnitTests.Features.MultiTenancy;

public class TenantCatalogRefreshServiceTests
{
    private static readonly TimeSpan Period = TimeSpan.FromMinutes(1);

    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(50);

    private const int MaxPolls = 100;

    private sealed class FakeStore : ITenantStore
    {
        private int _readings;

        public List<StoredTenant> Tenants { get; } = [];

        public Exception? FailWith { get; set; }

        public int Readings => Volatile.Read(ref _readings);

        public Task<IReadOnlyCollection<StoredTenant>> ListAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _readings);
            return FailWith is null
                ? Task.FromResult<IReadOnlyCollection<StoredTenant>>([..Tenants])
                : Task.FromException<IReadOnlyCollection<StoredTenant>>(FailWith);
        }
    }

    private sealed class RecordingLogger : ILogger<TenantCatalogRefreshService>
    {
        private int _errors;

        public int Errors => Volatile.Read(ref _errors);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Error)
                Interlocked.Increment(ref _errors);
        }
    }

    private readonly FakeStore _store = new();
    private readonly FakeTimeProvider _time = new();
    private readonly RecordingLogger _logger = new();
    private readonly StoreTenantCatalog _catalog;

    public TenantCatalogRefreshServiceTests()
    {
        _catalog = new StoreTenantCatalog(
            NullLogger<StoreTenantCatalog>.Instance,
            _store,
            [],
            [],
            [],
            Options.Create(new OidcOptions()),
            _time);
    }

    private TenantCatalogRefreshService Service()
        => new(_logger, _catalog, Options.Create(new OidcOptions { RefreshTenantsEvery = Period }), _time);

    private static StoredTenant Stored(string id)
        => new(new TenantDefinition { Id = id, Issuer = new Uri($"https://{id}.example.com") }, "1");

    // There is nobody to serve yet, so the process stops
    [Fact]
    public async Task AStoreUnreadableAtStartup_StopsTheServer()
    {
        _store.FailWith = new InvalidOperationException("the store of tenants is unreachable");

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Service().StartAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task EveryPeriod_TheStoreIsReadAgain()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme"));
        var service = Service();
        await service.StartAsync(ct);

        _store.Tenants.Add(Stored("globex"));
        await AdvanceUntilReadAsync(_store.Readings + 1);

        // A reading is counted as it starts and its tenants are served once it completes, so the look waits for that
        TenantDefinition? served = null;
        for (var polls = 0; served is null && polls < MaxPolls; polls++)
        {
            served = await _catalog.FindByIdAsync("globex", ct);
            if (served is null)
                await Task.Delay(PollInterval, ct);
        }

        Assert.NotNull(served);
        await service.StopAsync(ct);
    }

    [Fact]
    public async Task AFailedReadingAfterStartup_IsLogged_AndTheTenantsStayServed()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme"));
        var service = Service();
        await service.StartAsync(ct);

        _store.FailWith = new InvalidOperationException("the store of tenants is unreachable");
        await AdvanceUntilReadAsync(_store.Readings + 2);
        for (var polls = 0; _logger.Errors < 2 && polls < MaxPolls; polls++)
            await Task.Delay(PollInterval, ct);

        Assert.Equal(2, _logger.Errors);
        Assert.NotNull(await _catalog.FindByIdAsync("acme", ct));
        await service.StopAsync(ct);
    }

    // Advances a period at a time, so the test does not race the loop arming its timer
    private async Task AdvanceUntilReadAsync(int readings)
    {
        for (var polls = 0; _store.Readings < readings && polls < MaxPolls; polls++)
        {
            _time.Advance(Period);
            await Task.Delay(PollInterval, TestContext.Current.CancellationToken);
        }

        Assert.True(_store.Readings >= readings, "The store was not read again.");
    }
}
