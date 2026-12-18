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
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;


namespace Abblix.Oidc.Server.UnitTests.Features.MultiTenancy;

public class StoreTenantCatalogTests
{
    private sealed class FakeStore : ITenantStore
    {
        public List<StoredTenant> Tenants { get; } = [];

        public Exception? FailWith { get; set; }

        public int FailingReadings { get; set; }

        public TaskCompletionSource? HoldNextReading { get; set; }

        private int _readings;

        public int Readings => Volatile.Read(ref _readings);

        public async Task<IReadOnlyCollection<StoredTenant>> ListAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _readings);
            IReadOnlyCollection<StoredTenant> held = [..Tenants];
            if (HoldNextReading is { } hold)
            {
                HoldNextReading = null;
                await hold.Task;
            }

            if (FailWith is not null)
                throw FailWith;

            if (FailingReadings > 0)
            {
                FailingReadings--;
                throw new InvalidOperationException("the store of tenants did not answer this once");
            }

            return held;
        }
    }

    private sealed class RecordingLogger : ILogger<StoreTenantCatalog>
    {
        public List<string> Errors { get; } = [];

        public List<(int EventId, object? TenantId)> ErrorEvents { get; } = [];

        public List<(object? TenantId, object? Generation)> NotClosed { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (logLevel != LogLevel.Error)
                return;

            Errors.Add(formatter(state, exception));
            var values = (state as IEnumerable<KeyValuePair<string, object?>>)?.ToArray() ?? [];
            object? ValueOf(string name) => values.FirstOrDefault(pair => pair.Key == name).Value;
            ErrorEvents.Add((eventId.Id, ValueOf("TenantId")));
            if (eventId.Id == LogEvents.MultiTenancy.StoreTenantCatalog.TenantNotClosed)
                NotClosed.Add((ValueOf("TenantId"), ValueOf("Generation")));
        }
    }

    private sealed class FakeOpening : ITenantOpening
    {
        public HashSet<string> Failing { get; } = [];

        public TaskCompletionSource? Hold { get; set; }

        // An opening may report a stop as failures of the tenants it did not reach instead of throwing
        public bool ReportsAStopAsFailures { get; set; }

        public HashSet<string> ReadyBeforeTheStop { get; } = [];

        public async Task<IReadOnlyDictionary<string, Exception>> OpenAsync(
            IReadOnlyCollection<TenantDefinition> tenants,
            CancellationToken cancellationToken)
        {
            if (Hold is { } hold)
            {
                try
                {
                    await hold.Task.WaitAsync(cancellationToken);
                }
                catch (OperationCanceledException stop) when (ReportsAStopAsFailures)
                {
                    return tenants
                        .Where(tenant => !ReadyBeforeTheStop.Contains(tenant.Id))
                        .ToDictionary(tenant => tenant.Id, Exception (_) => stop);
                }
            }

            return tenants
                .Where(tenant => Failing.Contains(tenant.Id))
                .ToDictionary(
                    tenant => tenant.Id,
                    Exception (_) => new InvalidOperationException("the tenant's first key could not be minted"));
        }
    }

    private const string Version = "1";

    private readonly FakeStore _store = new();
    private readonly RecordingLogger _logger = new();
    private readonly FakeOpening _opening = new();
    private readonly FakeClosing _failingClosing = new() { Failing = { "acme" } };
    private readonly FakeClosing _closing = new();

    private readonly OidcOptions _options = new();

    private readonly FakeTimeProvider _time = new();

    private async Task ReadAfterAPeriodAsync(StoreTenantCatalog catalog, CancellationToken ct)
    {
        _time.Advance(_options.RefreshTenantsEvery);
        await catalog.RefreshAsync(ct);
    }

    private StoreTenantCatalog Catalog(ITenantStore? store = null, ITenantClosing[]? closings = null) => new(
        _logger,
        store ?? _store,
        [new TenantDefinitionsCheck()],
        [_opening],
        closings ?? [_closing],
        Options.Create(_options),
        _time);

    private static StoredTenant Stored(string id, string issuer, string version = Version)
        => new(new TenantDefinition { Id = id, Issuer = new Uri(issuer), Generation = "g1" }, version);

    [Theory]
    [InlineData("https://bro\u200Dken.example.com")]
    [InlineData("https://auth.example.com//broken")]
    public async Task ATenantTheChecksRefuse_IsLeftOut_AndTheOthersServed(string brokenIssuer)
    {
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("broken", brokenIssuer));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;

        await catalog.RefreshAsync(ct);

        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByIdAsync("broken", ct));
        Assert.Contains("broken", Assert.Single(_logger.Errors), StringComparison.Ordinal);
    }

    // Every party to a conflict is left out, so instances reading one store serve the same tenants in any order
    [Fact]
    public async Task TwoTenantsAtOneAddress_AreBothLeftOut()
    {
        _store.Tenants.Add(Stored("acme", "https://auth.example.com/tenants/x"));
        _store.Tenants.Add(Stored("globex", "https://auth.example.com/tenants/x"));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;

        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByIdAsync("globex", ct));
        Assert.Null(await catalog.FindByAddressAsync("auth.example.com", "/tenants/x/token", ct));
    }

    [Fact]
    public async Task ARefusalStandingAcrossReadings_IsLoggedOnce()
    {
        _store.Tenants.Add(Stored("broken", "https://bro\u200Dken.example.com"));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;

        await catalog.RefreshAsync(ct);
        await catalog.RefreshAsync(ct);

        Assert.Single(_logger.Errors);
    }

    [Fact]
    public async Task ANextReading_ServesWhatTheStoreGained_AndDropsWhatItLost()
    {
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;
        await catalog.RefreshAsync(ct);

        _store.Tenants.Clear();
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByAddressAsync("acme.example.com", "/", ct));
        Assert.NotNull(await catalog.FindByAddressAsync("globex.example.com", "/", ct));
    }

    [Fact]
    public async Task ATenantThatCannotBeOpened_IsLeftOutAndLogged_UntilAReadingOpensIt()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);

        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        _opening.Failing.Add("globex");
        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("globex", ct));
        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
        await catalog.RefreshAsync(ct);
        Assert.Single(_logger.Errors);

        _opening.Failing.Clear();
        await catalog.RefreshAsync(ct);

        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
    }

    [Fact]
    public async Task ATenantOfAStoreThatCannotBeOpened_OnTheFirstReading_IsLeftOut()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        _opening.Failing.Add("acme");
        var catalog = Catalog();

        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
        Assert.Single(_logger.Errors);
    }

    [Fact]
    public async Task ATenantTheSettingsDeclare_ThatCannotBeOpened_FailsTheFirstReading()
    {
        var ct = TestContext.Current.CancellationToken;
        var declared = new OidcOptions
        {
            Tenants = [new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.com") }],
        };
        _opening.Failing.Add("acme");
        var catalog = Catalog(new OptionsTenantStore(Options.Create(declared)));

        await Assert.ThrowsAsync<InvalidOperationException>(() => catalog.RefreshAsync(ct));

        _opening.Failing.Clear();
        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
    }

    [Fact]
    public async Task WhileANewTenantIsReadied_ARemovalIsServedAlready()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);

        _store.Tenants.Clear();
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var hold = new TaskCompletionSource();
        _opening.Hold = hold;
        var reading = catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByIdAsync("globex", ct));

        hold.SetResult();
        await reading;
        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
    }

    // The server starts only once every declared tenant is readied, so those openings are not cut short
    [Fact]
    public async Task TheTenantsTheSettingsDeclare_AreOpenedWithoutALimit_OnTheFirstReading()
    {
        var ct = TestContext.Current.CancellationToken;
        var declared = new OidcOptions
        {
            Tenants = [new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.com") }],
        };
        _options.RefreshTenantsEvery = TimeSpan.FromMilliseconds(1);
        var hold = new TaskCompletionSource();
        _opening.Hold = hold;
        var catalog = Catalog(new OptionsTenantStore(Options.Create(declared)));

        var reading = catalog.RefreshAsync(ct);
        await Task.Delay(_options.RefreshTenantsEvery * 100, ct);
        hold.SetResult();
        await reading;

        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
    }

    [Fact]
    public async Task AReadingStoppedWhileOpening_IsAStop_AndNoTenantIsLoggedAsNotReadied()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);

        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        _opening.Hold = new TaskCompletionSource();
        _opening.ReportsAStopAsFailures = true;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var reading = catalog.RefreshAsync(stop.Token);
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reading);
        Assert.Empty(_logger.Errors);
        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByIdAsync("globex", ct));
    }

    // New tenants too many to ready within one period come into service over several readings rather than never
    [Fact]
    public async Task OpeningsThatRunOutOfTime_ServeWhatTheyReadiedByThen()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        _options.RefreshTenantsEvery = TimeSpan.FromMilliseconds(1);
        _opening.Hold = new TaskCompletionSource();
        _opening.ReportsAStopAsFailures = true;
        _opening.ReadyBeforeTheStop.Add("acme");
        var catalog = Catalog();

        await catalog.RefreshAsync(ct);

        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByIdAsync("globex", ct));
    }

    [Fact]
    public async Task OpeningsThatDoNotFinishWithinTheRefreshPeriod_LeaveTheNewTenantsOut()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _options.RefreshTenantsEvery = TimeSpan.FromMilliseconds(1);
        _opening.Hold = new TaskCompletionSource();
        var catalog = Catalog();

        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.Single(_logger.Errors);
    }

    // The period's grace lets a request begun while the tenant was served finish with what was kept for it
    [Fact]
    public async Task ATenantGoneFromTheStore_IsReleased_OneRefreshPeriodAfterAReadingMissedIt()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        var acme = (await catalog.FindByIdAsync("acme", ct))!;
        var released = catalog.Released(acme);

        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        _time.Advance(_options.RefreshTenantsEvery - TimeSpan.FromSeconds(1));
        await catalog.RefreshAsync(ct);
        Assert.False(released.IsCancellationRequested);
        Assert.Same(acme, catalog.InForce(acme));

        _time.Advance(TimeSpan.FromSeconds(1));
        await catalog.RefreshAsync(ct);
        Assert.True(released.IsCancellationRequested);
        Assert.Null(catalog.InForce(acme));
    }

    [Fact]
    public async Task ACreationAskedForWhileItIsReleased_IsReleasedAlready()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        var acme = (await catalog.FindByIdAsync("acme", ct))!;
        bool? askedMeanwhile = null;
        catalog.Released(acme).Register(() => askedMeanwhile = catalog.Released(acme).IsCancellationRequested);

        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.True(askedMeanwhile);
    }

    [Fact]
    public async Task ACreationReleasedAgain_AfterTheClockWasSetBack_DoesNotFailTheReading()
    {
        var ct = TestContext.Current.CancellationToken;
        var start = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var now = start;
        var clock = new Moq.Mock<TimeProvider>();
        clock.Setup(provider => provider.GetUtcNow()).Returns(() => now);
        var catalog = new StoreTenantCatalog(
            _logger,
            _store,
            [new TenantDefinitionsCheck()],
            [_opening],
            [],
            Options.Create(_options),
            clock.Object);
        var pause = _options.RefreshTenantsEvery;

        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        now = start + pause;
        await catalog.RefreshAsync(ct);

        // The clock is set back, and the same creation is listed and dropped once more
        now = start;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        now = start + pause;
        await catalog.RefreshAsync(ct);

        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        await catalog.RefreshAsync(ct);
        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
    }

    [Fact]
    public async Task AReleaseThatFails_IsLogged_AndTheOthersAreReleased()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        catalog.Released((await catalog.FindByIdAsync("acme", ct))!)
            .Register(() => throw new InvalidOperationException("a limiter failed to be disposed"));
        var globex = catalog.Released((await catalog.FindByIdAsync("globex", ct))!);

        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.True(globex.IsCancellationRequested);
        Assert.Single(_logger.Errors);
    }

    [Fact]
    public async Task AReleasedTenant_IsClosed_AndAClosingThatFailsIsLogged()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var catalog = Catalog(closings: [_failingClosing, _closing]);
        await catalog.RefreshAsync(ct);

        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        Assert.Empty(_closing.Closed);

        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.Equal(["acme/g1", "globex/g1"], _closing.Closed.Order());
        Assert.Equal(["globex/g1"], _failingClosing.Closed);
        Assert.Equal(
            [(LogEvents.MultiTenancy.StoreTenantCatalog.TenantNotClosed, (object?)"acme")],
            _logger.ErrorEvents);
    }

    [Fact]
    public async Task TwoCreationsOfOneIdReleasedTogether_AreEachLoggedNotClosed()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog(closings: [_failingClosing]);
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        _store.Tenants.Add(new StoredTenant(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.com"), Generation = "g2" }, "2"));
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);

        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.Equal([("acme", "g1"), ("acme", "g2")], _logger.NotClosed.Order());
    }

    [Fact]
    public async Task AClosingThatDoesNotAnswer_IsCutOffAndCostsNoOtherClosing()
    {
        var ct = TestContext.Current.CancellationToken;
        var hanging = new FakeClosing { Hanging = { "acme" } };
        var heeding = new FakeClosing { HeedsItsToken = true };
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var catalog = Catalog(closings: [hanging, heeding]);
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        _time.Advance(_options.RefreshTenantsEvery);

        var reading = catalog.RefreshAsync(ct);
        Assert.False(reading.IsCompleted);
        _time.Advance(_options.RefreshTenantsEvery);

        // Bounded in real time too, so a closing never cut off turns the test red rather than hang it
        await reading.WaitAsync(TimeSpan.FromSeconds(10), ct);

        Assert.Equal(["acme/g1", "globex/g1"], heeding.Closed.Order());
        Assert.Equal(
            ["acme", "globex"],
            _logger.ErrorEvents
                .Where(entry => entry.EventId == LogEvents.MultiTenancy.StoreTenantCatalog.TenantNotClosed)
                .Select(entry => (string)entry.TenantId!)
                .Order());
    }

    // No released tenant is handed to a closing again, so each one not closed is logged with its id
    [Fact]
    public async Task AReadingStoppedWhileClosing_LogsEveryTenantNotClosed()
    {
        var ct = TestContext.Current.CancellationToken;
        var hanging = new FakeClosing { Hanging = { "acme", "globex" } };
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var catalog = Catalog(closings: [hanging]);
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        _time.Advance(_options.RefreshTenantsEvery);

        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var reading = catalog.RefreshAsync(stopping.Token);
        await stopping.CancelAsync();
        await Record.ExceptionAsync(() => reading);

        Assert.Equal(
            ["acme", "globex"],
            _logger.ErrorEvents
                .Where(entry => entry.EventId == LogEvents.MultiTenancy.StoreTenantCatalog.TenantNotClosed)
                .Select(entry => (string)entry.TenantId!)
                .Order());
    }

    [Fact]
    public async Task ACreationReplacedByANewOne_IsClosedInItsOwnLastDefinition()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        _store.Tenants.Add(Stored("acme", "https://acme.example.net", "2"));
        await catalog.RefreshAsync(ct);

        _store.Tenants.Clear();
        _store.Tenants.Add(new StoredTenant(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.org"), Generation = "g2" }, "3"));
        await catalog.RefreshAsync(ct);
        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.Equal(["acme/g1"], _closing.Closed);
        Assert.Equal(["https://acme.example.net"], _closing.Issuers);
    }

    // What the creation kept was kept under the definition last served, so it is closed in that one
    [Fact]
    public async Task ATenantChangedWithinItsCreation_IsClosedInTheDefinitionLastServed()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        _store.Tenants.Clear();
        _store.Tenants.Add(Stored("acme", "https://acme.example.net", "2"));
        await catalog.RefreshAsync(ct);

        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.Equal(["https://acme.example.net"], _closing.Issuers);
    }

    // What was kept for the tenant, its registered clients included, has to outlive a mistake in its definition
    [Fact]
    public async Task ATenantTheChecksRefuse_IsNotReleased()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        var released = catalog.Released((await catalog.FindByIdAsync("acme", ct))!);

        // A second tenant claiming the same address has the checks refuse both
        _store.Tenants.Add(Stored("globex", "https://acme.example.com"));
        await catalog.RefreshAsync(ct);
        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.False(released.IsCancellationRequested);
    }

    [Fact]
    public async Task ATenantCreatedAgain_ReleasesItsFormerCreation()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        var former = catalog.Released((await catalog.FindByIdAsync("acme", ct))!);

        _store.Tenants.Clear();
        _store.Tenants.Add(new StoredTenant(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.com"), Generation = "g2" },
            Version));
        await catalog.RefreshAsync(ct);
        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.True(former.IsCancellationRequested);
        Assert.False(catalog.Released((await catalog.FindByIdAsync("acme", ct))!).IsCancellationRequested);
    }

    // A creation the store never listed is never released: the catalog cannot tell it is gone
    [Fact]
    public async Task ACreationReleasedLately_IsReleasedAlready_AndOneNeverListed_IsNeverReleased()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        await catalog.RefreshAsync(ct);
        var acme = (await catalog.FindByIdAsync("acme", ct))!;
        _store.Tenants.Clear();
        await catalog.RefreshAsync(ct);
        await ReadAfterAPeriodAsync(catalog, ct);

        Assert.True(catalog.Released(acme).IsCancellationRequested);
        Assert.False(catalog.Released(new TenantDefinition { Id = "globex", Issuer = new Uri("https://globex.example.com") })
            .CanBeCanceled);

        // Released already through every reading of one pause, however often the store is read, and forgotten
        // after it, so the record does not grow
        await catalog.RefreshAsync(ct);
        Assert.True(catalog.Released(acme).IsCancellationRequested);
        await ReadAfterAPeriodAsync(catalog, ct);
        Assert.False(catalog.Released(acme).CanBeCanceled);
    }

    // What was built from the definition is kept only while the same definition is served
    [Fact]
    public async Task AnUnchangedTenant_KeepsItsDefinition_AndAChangedOneIsReplaced()
    {
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;
        await catalog.RefreshAsync(ct);
        var served = await catalog.FindByIdAsync("acme", ct);

        _store.Tenants[0] = Stored("acme", "https://acme.example.com");
        await catalog.RefreshAsync(ct);
        Assert.Same(served, await catalog.FindByIdAsync("acme", ct));

        _store.Tenants[0] = Stored("acme", "https://acme.example.com", version: "2");
        await catalog.RefreshAsync(ct);
        Assert.NotSame(served, await catalog.FindByIdAsync("acme", ct));
    }

    [Fact]
    public async Task AFailedReading_KeepsTheTenantsOfTheLastOne()
    {
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;
        await catalog.RefreshAsync(ct);

        _store.FailWith = new InvalidOperationException("the store of tenants is unreachable");
        await Assert.ThrowsAsync<InvalidOperationException>(() => catalog.RefreshAsync(ct));

        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
    }

    [Fact]
    public async Task AnOlderReading_DoesNotReplaceANewerOne()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var catalog = Catalog();
        var release = new TaskCompletionSource();
        _store.HoldNextReading = release;

        var older = catalog.RefreshAsync(ct);
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var newer = catalog.RefreshAsync(ct);
        release.SetResult();
        await Task.WhenAll(older, newer);

        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
    }

    [Fact]
    public async Task AFailedFirstReading_IsNotKept()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.FailingReadings = 1;
        var catalog = Catalog();

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await catalog.FindByIdAsync("acme", ct));
        Assert.NotNull(await catalog.FindByIdAsync("acme", ct));
    }

    [Fact]
    public async Task AnIdHeldTwice_OrNone_IsLeftOut_ReadingAfterReading()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        _store.Tenants.Add(Stored("acme", "https://acme2.example.com"));
        _store.Tenants.Add(Stored(null!, "https://nobody.example.com"));
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        var catalog = Catalog();

        await catalog.RefreshAsync(ct);
        await catalog.RefreshAsync(ct);

        Assert.Null(await catalog.FindByIdAsync("acme", ct));
        Assert.Null(await catalog.FindByAddressAsync("nobody.example.com", "/", ct));
        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
        Assert.Equal(2, _logger.Errors.Count);
    }

    [Fact]
    public async Task QuestionsArrivingBeforeAnyReading_ShareOne()
    {
        var ct = TestContext.Current.CancellationToken;
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));
        var release = new TaskCompletionSource();
        _store.HoldNextReading = release;
        var catalog = Catalog();

        var first = AskAsync();
        var second = AskAsync();
        release.SetResult();
        await Task.WhenAll(first, second);

        Assert.Equal(1, _store.Readings);

        async Task<TenantDefinition?> AskAsync() => await catalog.FindByIdAsync("acme", ct);
    }

    // As in a container no host started, where nothing refreshes the catalog
    [Fact]
    public async Task AskedBeforeAnyReading_TheCatalogReadsTheStore()
    {
        _store.Tenants.Add(Stored("acme", "https://acme.example.com"));

        Assert.NotNull(await Catalog().FindByIdAsync("acme", TestContext.Current.CancellationToken));
    }

    private sealed class FakeClosing : ITenantClosing
    {
        public HashSet<string> Failing { get; } = new(StringComparer.Ordinal);

        public HashSet<string> Hanging { get; } = new(StringComparer.Ordinal);

        public bool HeedsItsToken { get; init; }

        public List<string> Closed { get; } = [];

        public List<string> Issuers { get; } = [];

        public async Task<IReadOnlyDictionary<TenantDefinition, Exception>> CloseAsync(
            IReadOnlyCollection<TenantDefinition> tenants,
            CancellationToken cancellationToken)
        {
            var failures = new Dictionary<TenantDefinition, Exception>();
            foreach (var tenant in tenants)
            {
                if (Failing.Contains(tenant.Id))
                {
                    failures[tenant] = new InvalidOperationException("the tenant's streams could not be deleted");
                    continue;
                }

                if (Hanging.Contains(tenant.Id))
                    await Task.Delay(Timeout.Infinite, cancellationToken);

                if (HeedsItsToken)
                    cancellationToken.ThrowIfCancellationRequested();

                Closed.Add($"{tenant.Id}/{tenant.Generation}");
                Issuers.Add(tenant.Issuer.OriginalString);
            }

            return failures;
        }
    }

    [Theory]
    [InlineData("acme:eu", "")]
    [InlineData("acme~eu", "")]
    [InlineData("acme.eu", "")]
    [InlineData("acme/eu", "")]
    [InlineData("acme eu", "")]
    [InlineData("münchen", "")]
    [InlineData("acme", "g:1")]
    [InlineData("acme", "g~1")]
    public async Task ATenantThatCannotNameItsData_IsLeftOut_WithoutAnyCheck(string id, string generation)
    {
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        _store.Tenants.Add(new StoredTenant(
            new TenantDefinition { Id = id, Issuer = new Uri("https://acme.example.com"), Generation = generation },
            Version));
        var catalog = new StoreTenantCatalog(
            _logger, _store, [], [_opening], [_closing], Options.Create(_options), _time);
        var ct = TestContext.Current.CancellationToken;

        await catalog.RefreshAsync(ct);

        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
        Assert.Null(await catalog.FindByIdAsync(id, ct));
        Assert.Contains(id, Assert.Single(_logger.Errors), StringComparison.Ordinal);
    }

    // A store's deserializer can leave the generation null despite its declared type
    [Fact]
    public async Task ATenantStoredWithANullGeneration_IsServedAsOneWithNone()
    {
        _store.Tenants.Add(Stored("globex", "https://globex.example.com"));
        _store.Tenants.Add(new StoredTenant(
            new TenantDefinition { Id = "acme", Issuer = new Uri("https://acme.example.com"), Generation = null! },
            Version));
        var catalog = Catalog();
        var ct = TestContext.Current.CancellationToken;

        await catalog.RefreshAsync(ct);

        Assert.NotNull(await catalog.FindByIdAsync("globex", ct));
        Assert.Equal(string.Empty, (await catalog.FindByIdAsync("acme", ct))?.Generation);
    }
}
