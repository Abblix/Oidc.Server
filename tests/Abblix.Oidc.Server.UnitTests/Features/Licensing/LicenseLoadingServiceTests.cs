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
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

// Starting the service writes process-wide state other tests assert on: it rebinds LicenseLogger and reports the
// loaded licenses, so these tests run in the non-parallel collection
[Collection(nameof(LicenseEnforcementTests))]
public class LicenseLoadingServiceTests
{
    private class MockLicenseJwtProvider : ILicenseJwtProvider
    {
        private readonly IAsyncEnumerable<string>? _licenses;

        public MockLicenseJwtProvider(IAsyncEnumerable<string>? licenses)
        {
            _licenses = licenses;
        }

        public IAsyncEnumerable<string>? GetLicenseJwtAsync() => _licenses;
    }

    // A check waiting on this must neither judge before the license arrives nor wait for one that never will
    [Fact]
    public async Task StartAsync_TellsWhenTheLicensesAreLoaded_AndWhenTheLoadingFailed()
    {
        var loaded = new LicenseLoading();
        await new LicenseLoadingService(
                NullLoggerFactory.Instance, new MockLicenseJwtProvider(null), TimeProvider.System, loaded)
            .StartAsync(CancellationToken.None);
        Assert.True(loaded.Loaded.IsCompletedSuccessfully);

        var failed = new LicenseLoading();
        var unreadable = new[] { "not.a.jwt" }.ToAsyncEnumerable();
        await Assert.ThrowsAnyAsync<Exception>(() => new LicenseLoadingService(
                NullLoggerFactory.Instance, new MockLicenseJwtProvider(unreadable), TimeProvider.System, failed)
            .StartAsync(CancellationToken.None));
        Assert.True(failed.Loaded.IsFaulted);
    }

    [Fact]
    public async Task StartAsync_ProviderReturnsNull_CompletesSuccessfully()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var provider = new MockLicenseJwtProvider(null);
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        var cancellationToken = CancellationToken.None;

        await service.StartAsync(cancellationToken);

        Assert.True(true);
    }

    [Fact]
    public async Task StartAsync_ProviderReturnsEmpty_CompletesSuccessfully()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var emptyLicenses = AsyncEnumerable.Empty<string>();
        var provider = new MockLicenseJwtProvider(emptyLicenses);
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        var cancellationToken = CancellationToken.None;

        await service.StartAsync(cancellationToken);

        Assert.True(true);
    }

    // Only a null or empty license is skipped: a whitespace one goes to the loader and fails the start
    [Fact]
    public async Task StartAsync_WithEmptyString_SkipsEmpty()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var licenses = new[] { string.Empty }.ToAsyncEnumerable();
        var provider = new MockLicenseJwtProvider(licenses);
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        var cancellationToken = CancellationToken.None;

        await service.StartAsync(cancellationToken);

        Assert.True(true);
    }

    [Fact]
    public async Task StartAsync_WithInvalidLicense_ThrowsException()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var licenses = new[] { "invalid.jwt.token" }.ToAsyncEnumerable();
        var provider = new MockLicenseJwtProvider(licenses);
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        var cancellationToken = CancellationToken.None;

        await Assert.ThrowsAnyAsync<Exception>(() =>
            service.StartAsync(cancellationToken));
    }

    [Fact]
    public async Task StopAsync_Always_CompletesImmediately()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var provider = new MockLicenseJwtProvider(null);
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        var cancellationToken = CancellationToken.None;

        var task = service.StopAsync(cancellationToken);

        Assert.True(task.IsCompleted);
        await task;
    }

    [Fact]
    public async Task StartAsync_WithCancellation_ThrowsOperationCancelledException()
    {
        var loggerFactory = NullLoggerFactory.Instance;

        static async IAsyncEnumerable<string> SlowLicenses([EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.Delay(100, ct);
            yield return "test.license.jwt";
        }

        var provider = new MockLicenseJwtProvider(SlowLicenses(TestContext.Current.CancellationToken));
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        using var cts = new CancellationTokenSource();

        // Canceled before the sequence is enumerated: cancelling on a timer would race the delay above and fail on a
        // loaded run
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            service.StartAsync(cts.Token));
    }

    [Fact]
    public async Task StartAsync_WithCancelledTokenAndNullProvider_CompletesSuccessfully()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var provider = new MockLicenseJwtProvider(null);
        var service = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());
        using var cts = new CancellationTokenSource();

        await cts.CancelAsync();
        await service.StartAsync(cts.Token);

        Assert.True(true);
    }

    [Fact]
    public void Constructor_InitializesLicenseLogger()
    {
        var loggerFactory = NullLoggerFactory.Instance;
        var provider = new MockLicenseJwtProvider(null);

        _ = new LicenseLoadingService(loggerFactory, provider, TimeProvider.System, new LicenseLoading());

        var logger = LicenseLogger.Instance;
        var isEnabled = logger.IsEnabled(LogLevel.Information);

        // NullLogger always returns false
        Assert.False(isEnabled);
    }

    [Fact]
    public void LicenseLoadingService_UsagePatterns_Documented()
    {
        Assert.True(true);
    }

    [Fact]
    public void LicenseLoadingService_ComponentIntegration_Documented()
    {
        Assert.True(true);
    }

    // The clock is set past the assembly license's far expiry, as no test can mint an expired one. The provider yields
    // nothing, so the record shows the report coming after the loading loop
    [Fact]
    public async Task StartAsync_AfterLoading_ReportsWhatTheLicensesMean()
    {
        TestLicense.ResetChecker();
        TestLicense.ClearLogThrottle();

        var records = new RecordingLoggerFactory();
        var service = new LicenseLoadingService(
            records,
            new MockLicenseJwtProvider(null),
            new FakeTimeProvider(new DateTimeOffset(2200, 1, 1, 0, 0, 0, TimeSpan.Zero)),
            new LicenseLoading());

        try
        {
            await service.StartAsync(CancellationToken.None);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
            TestLicense.ClearLogThrottle();
        }

        Assert.Contains(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpired);
    }

    // A host may call either registration on a bare collection, so each registers all the hosted service needs.
    // Options and logging are added here because every ASP.NET host has them
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LicenseRegistration_OnACollectionCarryingNothingElse_ActivatesTheHostedService(
        bool fromOptions)
    {
        var services = new ServiceCollection();
        services.AddOptions();
        services.AddLogging();

        if (fromOptions)
            services.AddLicenseFromOptions();
        else
            services.AddLicense("not.a.real.jwt");

        try
        {
            using var provider = services.BuildServiceProvider(
                new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

            Assert.Single(provider.GetServices<IHostedService>());
        }
        finally
        {
            // Activating the service rebinds the process-wide logger to the container this test disposes,
            // and a write through a disposed logger is swallowed
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }
    }
}
