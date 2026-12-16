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

using Abblix.Oidc.Server.Features.Licensing;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

// LicenseLogger is a singleton and ClearLogThrottle empties its whole window map, so beside a class asserting on
// either, these tests would wipe its window or write into its recorder
[Collection(nameof(LicenseEnforcementTests))]
public partial class LicenseManagerTests
{
    private static License CreateLicense(int? notBefore, int? expiresAt, int? gracePeriod = null)
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        return new License
        {
            NotBefore = notBefore.HasValue ? utcNow.AddDays(notBefore.Value) : null,
            ExpiresAt = expiresAt.HasValue ? utcNow.AddDays(expiresAt.Value) : null,
            GracePeriod = gracePeriod.HasValue ? utcNow.AddDays(gracePeriod.Value) : null,
        };
    }

    [Fact]
    public void AddLicense_ShouldInsertLicensesInSortedOrder()
    {
        var manager = new LicenseManager();
        var license1 = CreateLicense(-1, 1);
        var license2 = CreateLicense(-3, -1);
        var license3 = CreateLicense(1, 3);

        manager.AddLicense(license1);
        manager.AddLicense(license2);
        manager.AddLicense(license3);

        var licenses = manager.GetLicenses().ToList();

        Assert.Equal(new[] { license2, license1, license3 }, licenses);
    }

    [Fact]
    public void GenerateActiveLicense_ShouldReturnCorrectActiveLicense()
    {
        var manager = new LicenseManager();
        var activeLicense = CreateLicense(-1, 10);
        var expiredLicense = CreateLicense(-20, -10);
        var futureLicense = CreateLicense(1, 20);

        manager.AddLicense(futureLicense);
        manager.AddLicense(expiredLicense);
        manager.AddLicense(activeLicense);

        var result = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());

        Assert.NotNull(result);
        Assert.Equal(activeLicense, result);
    }

    [Fact]
    public void GenerateActiveLicense_ShouldCorrectlyHandleGracePeriodLicenses()
    {
        var manager = new LicenseManager();
        var gracePeriodLicense = CreateLicense(-10, -5, 5);
        var activeLicense = CreateLicense(-1, 10);

        manager.AddLicense(gracePeriodLicense);
        manager.AddLicense(activeLicense);

        var result = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());

        // Active license should take precedence over grace period license
        Assert.NotNull(result);
        Assert.Equal(activeLicense, result);
    }

    [Fact]
    public void GenerateActiveLicense_ShouldLogWarningForExpiringLicenses()
    {
        var manager = new LicenseManager();
        var nearExpiryLicense = CreateLicense(-1, 30);

        manager.AddLicense(nearExpiryLicense);

        var result = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());

        Assert.NotNull(result);
    }


    [Fact]
    public void AddLicense_ConcurrentCalls_HandledSafely()
    {
        var manager = new LicenseManager();
        var licenseCount = 100;
        var licenses = Enumerable.Range(0, licenseCount)
            .Select(i => CreateLicense(-10 + i, 10 + i))
            .ToList();

        Parallel.ForEach(licenses, license =>
        {
            manager.AddLicense(license);
        });

        var result = manager.GetLicenses().ToList();
        Assert.Equal(licenseCount, result.Count);
    }

    [Fact]
    public async Task TryGetCurrentLicenseLimit_ConcurrentReadsAndWrites_NoExceptions()
    {
        var manager = new LicenseManager();
        var activeLicense = CreateLicense(-5, 10);
        manager.AddLicense(activeLicense);

        var exceptions = new List<Exception>();
        using var cancellationSource = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        var readTask = Task.Run(() =>
        {
            try
            {
                while (!cancellationSource.Token.IsCancellationRequested)
                {
                    var license = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());
                    Assert.NotNull(license);
                }
            }
            catch (Exception ex)
            {
                lock (exceptions)
                {
                    exceptions.Add(ex);
                }
            }
        }, TestContext.Current.CancellationToken);

        var writeTask = Task.Run(async () =>
        {
            try
            {
                var counter = 0;
                while (!cancellationSource.Token.IsCancellationRequested)
                {
                    manager.AddLicense(CreateLicense(-1 - counter, 10 + counter));
                    counter++;
                    try
                    {
                        await Task.Delay(10, cancellationSource.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                lock (exceptions)
                {
                    exceptions.Add(ex);
                }
            }
        }, TestContext.Current.CancellationToken);

        await Task.WhenAll(readTask, writeTask);

        Assert.Empty(exceptions);
    }

    [Fact]
    public void TryGetCurrentLicenseLimit_MultipleThreads_ConsistentResults()
    {
        var manager = new LicenseManager();
        var license = new License
        {
            ClientLimit = 100,
            IssuerLimit = 50,
            NotBefore = TimeProvider.System.GetUtcNow().AddDays(-1),
            ExpiresAt = TimeProvider.System.GetUtcNow().AddDays(10)
        };
        manager.AddLicense(license);

        var results = new List<License>();
        var lockObj = new object();

        Parallel.For(0, 10, _ =>
        {
            var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());
            lock (lockObj)
            {
                results.Add(result!);
            }
        });

        Assert.Equal(10, results.Count);
        Assert.All(results, r =>
        {
            Assert.Equal(100, r.ClientLimit);
            Assert.Equal(50, r.IssuerLimit);
        });
    }

    // The scan starts at the head every time: the active license sorts before the expired one, so a remembered start
    // index would skip it
    [Fact]
    public void ActiveLicenseSortingBeforeAnExpiredOne_IsNotSkipped()
    {
        var manager = new LicenseManager();
        manager.AddLicense(CreateLicense(-20, -10));
        manager.AddLicense(CreateLicense(-30, 10));

        var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());

        Assert.NotNull(result);
    }

    [Fact]
    public void TryGetCurrentLicenseLimit_NoLicenses_ReturnsNull()
    {
        var manager = new LicenseManager();

        var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());

        Assert.Null(result);
    }

    [Fact]
    public void TryGetCurrentLicenseLimit_AllLicensesExpired_ReturnsNull()
    {
        var manager = new LicenseManager();
        manager.AddLicense(CreateLicense(-20, -10));
        manager.AddLicense(CreateLicense(-30, -20));

        var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());

        Assert.Null(result);
    }

    [Fact]
    public void TryGetCurrentLicenseLimit_OnlyGracePeriodLicense_ReturnsGraceLicense()
    {
        var manager = new LicenseManager();
        var graceLicense = CreateLicense(-10, -1, 5);

        manager.AddLicense(graceLicense);

        var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());

        Assert.NotNull(result);
        Assert.Equal(graceLicense.ExpiresAt, result.ExpiresAt);
    }

    [Fact]
    public void GenerateActiveLicense_MultipleOverlappingLicenses_AggregatesCorrectly()
    {
        var manager = new LicenseManager();

        var license1 = new License
        {
            ClientLimit = 10,
            IssuerLimit = 5,
            ValidIssuers = new HashSet<string>(StringComparer.Ordinal) { "https://issuer1.com" },
            NotBefore = TimeProvider.System.GetUtcNow().AddDays(-5),
            ExpiresAt = TimeProvider.System.GetUtcNow().AddDays(10)
        };

        var license2 = new License
        {
            ClientLimit = 20,
            IssuerLimit = 10,
            ValidIssuers = new HashSet<string>(StringComparer.Ordinal) { "https://issuer2.com" },
            NotBefore = TimeProvider.System.GetUtcNow().AddDays(-3),
            ExpiresAt = TimeProvider.System.GetUtcNow().AddDays(15)
        };

        manager.AddLicense(license1);
        manager.AddLicense(license2);

        var result = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());

        Assert.NotNull(result);
        Assert.Equal(20, result.ClientLimit);
        Assert.Equal(10, result.IssuerLimit);
        Assert.Equal(license1.ExpiresAt, result.ExpiresAt);
        Assert.NotNull(result.ValidIssuers);
        Assert.Equal(2, result.ValidIssuers.Count);
        Assert.Contains("https://issuer1.com", result.ValidIssuers);
        Assert.Contains("https://issuer2.com", result.ValidIssuers);
    }

    [Fact]
    public void TryGetCurrentLicenseLimit_FutureLicense_ReturnsNull()
    {
        var manager = new LicenseManager();
        manager.AddLicense(CreateLicense(1, 10));

        var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());

        Assert.Null(result);
    }

    [Fact]
    public void TryGetCurrentLicenseLimit_LicenseTransition_ActiveToGracePeriod()
    {
        var manager = new LicenseManager();
        var utcNow = TimeProvider.System.GetUtcNow();

        var license = new License
        {
            ClientLimit = 50,
            NotBefore = utcNow.AddDays(-10),
            ExpiresAt = utcNow.AddMinutes(5),
            GracePeriod = utcNow.AddDays(1)
        };
        manager.AddLicense(license);

        var resultNow = manager.TryGetCurrentLicenseLimit(utcNow);
        Assert.NotNull(resultNow);
        Assert.Equal(50, resultNow.ClientLimit);

        var resultFuture = manager.TryGetCurrentLicenseLimit(utcNow.AddMinutes(10));
        Assert.NotNull(resultFuture);
        Assert.Equal(50, resultFuture.ClientLimit);

        var resultAfterGrace = manager.TryGetCurrentLicenseLimit(utcNow.AddDays(2));
        Assert.Null(resultAfterGrace);
    }

    [Fact]
    public void GenerateActiveLicense_UnlimitedLicenses_HandledCorrectly()
    {
        var manager = new LicenseManager();

        var unlimitedLicense = new License
        {
            ClientLimit = null,
            IssuerLimit = null,
            NotBefore = TimeProvider.System.GetUtcNow().AddDays(-1),
            ExpiresAt = TimeProvider.System.GetUtcNow().AddDays(10)
        };

        manager.AddLicense(unlimitedLicense);

        var result = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());

        Assert.NotNull(result);
        Assert.Null(result.ClientLimit);
        Assert.Null(result.IssuerLimit);
    }

    [Fact]
    public void AddLicense_DuplicateLicense_AddedMultipleTimes()
    {
        var manager = new LicenseManager();
        var license = CreateLicense(-5, 10);

        manager.AddLicense(license);
        manager.AddLicense(license);
        manager.AddLicense(license);

        var licenses = manager.GetLicenses().ToList();
        Assert.Equal(3, licenses.Count);
    }

    [Fact]
    public void AddLicense_LargeNumberOfLicenses_PerformanceTest()
    {
        var manager = new LicenseManager();
        const int licenseCount = 1000;

        // All licenses span from past to future, ensuring at least some are currently active
        var startTime = TimeProvider.System.GetUtcNow();
        for (var i = 0; i < licenseCount; i++)
        {
            var offset = i - licenseCount / 2;
            var notBefore = offset - 10;
            var expiresAt = offset + 10;
            manager.AddLicense(CreateLicense(notBefore, expiresAt));
        }
        var addDuration = TimeProvider.System.GetUtcNow() - startTime;

        var retrieveStart = TimeProvider.System.GetUtcNow();
        var result = manager.TryGetCurrentLicenseLimit(TimeProvider.System.GetUtcNow());
        var retrieveDuration = TimeProvider.System.GetUtcNow() - retrieveStart;

        Assert.NotNull(result);
        Assert.Equal(licenseCount, manager.GetLicenses().Count());

        Assert.True(addDuration.TotalSeconds < 5, $"Adding {licenseCount} licenses took {addDuration.TotalSeconds}s");
        Assert.True(retrieveDuration.TotalMilliseconds < 500, $"Retrieving license took {retrieveDuration.TotalMilliseconds}ms");
    }
}
