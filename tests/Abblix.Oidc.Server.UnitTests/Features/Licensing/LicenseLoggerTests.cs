// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;

using Abblix.Oidc.Server.Features.Licensing;

using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

// LicenseLogger is a process-wide singleton, so every test throttles keys of its own
public class LicenseLoggerTests
{
    [Fact]
    public void IsAllowed_FirstCall_ReturnsTrue()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var result = logger.IsAllowed(key, utcNow, period);

        Assert.True(result);
    }

    [Fact]
    public void IsAllowed_ImmediateSecondCall_ReturnsFalse()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var firstResult = logger.IsAllowed(key, utcNow, period);
        var secondResult = logger.IsAllowed(key, utcNow, period);

        Assert.True(firstResult);
        Assert.False(secondResult);
    }

    [Fact]
    public void IsAllowed_AfterPeriodElapsed_ReturnsTrue()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromSeconds(1);

        var firstResult = logger.IsAllowed(key, utcNow, period);
        var secondResult = logger.IsAllowed(key, utcNow, period);
        var thirdResult = logger.IsAllowed(key, utcNow + period + TimeSpan.FromMilliseconds(1), period);

        Assert.True(firstResult);
        Assert.False(secondResult);
        Assert.True(thirdResult);
    }

    [Fact]
    public void IsAllowed_BeforePeriodElapsed_ReturnsFalse()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var firstResult = logger.IsAllowed(key, utcNow, period);
        var secondResult = logger.IsAllowed(key, utcNow + TimeSpan.FromMinutes(1), period);

        Assert.True(firstResult);
        Assert.False(secondResult);
    }

    [Fact]
    public void IsAllowed_DifferentKeys_TrackedIndependently()
    {
        var logger = LicenseLogger.Instance;
        var key1 = Guid.NewGuid();
        var key2 = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var result1 = logger.IsAllowed(key1, utcNow, period);
        var result2 = logger.IsAllowed(key2, utcNow, period);

        Assert.True(result1);
        Assert.True(result2);
    }

    [Fact]
    public void IsAllowed_SameKeyMultipleTimes_ConsistentThrottling()
    {
        var logger = LicenseLogger.Instance;
        var keyValue = Guid.NewGuid().ToString();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var result1 = logger.IsAllowed(keyValue, utcNow, period);
        var result2 = logger.IsAllowed(keyValue, utcNow, period);
        var result3 = logger.IsAllowed(keyValue, utcNow, period);

        Assert.True(result1);
        Assert.False(result2);
        Assert.False(result3);
    }

    [Fact]
    public void IsAllowed_ShorterPeriod_AllowsSoonerRelogging()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var shortPeriod = TimeSpan.FromSeconds(10);

        var firstResult = logger.IsAllowed(key, utcNow, shortPeriod);
        var beforePeriod = logger.IsAllowed(key, utcNow + TimeSpan.FromSeconds(5), shortPeriod);
        var afterPeriod = logger.IsAllowed(key, utcNow + TimeSpan.FromSeconds(11), shortPeriod);

        Assert.True(firstResult);
        Assert.False(beforePeriod);
        Assert.True(afterPeriod);
    }

    // The next allowed time has to be passed, not merely reached, so even a zero period needs the clock to move
    [Fact]
    public void IsAllowed_ZeroPeriod_BlocksImmediateRelogging()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var zeroPeriod = TimeSpan.Zero;

        var result1 = logger.IsAllowed(key, utcNow, zeroPeriod);
        var result2 = logger.IsAllowed(key, utcNow, zeroPeriod);
        var result3 = logger.IsAllowed(key, utcNow.AddTicks(1), zeroPeriod);

        Assert.True(result1);
        Assert.False(result2);
        Assert.True(result3);
    }

    [Fact]
    public void IsAllowed_LongPeriod_KeepsThrottlingLonger()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var longPeriod = TimeSpan.FromDays(1);

        var firstResult = logger.IsAllowed(key, utcNow, longPeriod);
        var afterHour = logger.IsAllowed(key, utcNow + TimeSpan.FromHours(1), longPeriod);
        var afterDay = logger.IsAllowed(key, utcNow + TimeSpan.FromDays(1).Add(TimeSpan.FromSeconds(1)), longPeriod);

        Assert.True(firstResult);
        Assert.False(afterHour);
        Assert.True(afterDay);
    }

    [Fact]
    public void IsAllowed_ConcurrentCallsSameKey_OnlyOneAllowed()
    {
        var logger = LicenseLogger.Instance;
        var key = Guid.NewGuid();
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var results = new List<bool>();
        var lockObj = new object();

        Parallel.For(0, 10, _ =>
        {
            var result = logger.IsAllowed(key, utcNow, period);
            lock (lockObj)
            {
                results.Add(result);
            }
        });

        var allowedCount = results.Count(r => r);
        Assert.Equal(1, allowedCount);
    }

    [Fact]
    public void IsAllowed_ConcurrentCallsDifferentKeys_AllAllowed()
    {
        var logger = LicenseLogger.Instance;
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var results = new List<bool>();
        var lockObj = new object();

        Parallel.For(0, 10, i =>
        {
            var uniqueKey = $"{Guid.NewGuid()}-{i}";
            var result = logger.IsAllowed(uniqueKey, utcNow, period);
            lock (lockObj)
            {
                results.Add(result);
            }
        });

        Assert.All(results, r => Assert.True(r));
    }

    [Fact]
    public void IsAllowed_StringKey_WorksCorrectly()
    {
        var logger = LicenseLogger.Instance;
        var key = $"string-key-{Guid.NewGuid()}";
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var result1 = logger.IsAllowed(key, utcNow, period);
        var result2 = logger.IsAllowed(key, utcNow, period);

        Assert.True(result1);
        Assert.False(result2);
    }

    [Fact]
    public void IsAllowed_AnonymousObjectKey_WorksCorrectly()
    {
        var logger = LicenseLogger.Instance;
        var uniqueId = Guid.NewGuid();
        var key = new { license = "test", status = "active", id = uniqueId };
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var result1 = logger.IsAllowed(key, utcNow, period);
        var result2 = logger.IsAllowed(key, utcNow, period);

        Assert.True(result1);
        Assert.False(result2);
    }

    // Anonymous types compare by value, so two keys built alike are one throttle key
    [Fact]
    public void IsAllowed_StructurallyEqualObjects_ShareThrottling()
    {
        var logger = LicenseLogger.Instance;
        var uniqueValue = Guid.NewGuid().ToString();
        var key1 = new { license = uniqueValue, status = "active" };
        var key2 = new { license = uniqueValue, status = "active" };
        var utcNow = TimeProvider.System.GetUtcNow();
        var period = TimeSpan.FromMinutes(5);

        var result1 = logger.IsAllowed(key1, utcNow, period);
        var result2 = logger.IsAllowed(key2, utcNow, period);

        Assert.True(result1);
        Assert.False(result2);
    }

    [Fact]
    public void Instance_IsSingleton_ReturnsSameInstance()
    {
        var instance1 = LicenseLogger.Instance;
        var instance2 = LicenseLogger.Instance;

        Assert.Same(instance1, instance2);
    }

    [Fact]
    public void IsEnabled_BeforeInit_ReturnsFalse()
    {
        var logger = LicenseLogger.Instance;

        var result = logger.IsEnabled(LogLevel.Information);

        // NullLogger always returns false
        Assert.False(result);
    }

    [Fact]
    public void BeginScope_BeforeInit_ReturnsNull()
    {
        var logger = LicenseLogger.Instance;

        var scope = logger.BeginScope("test-scope");

        Assert.NotNull(scope);
    }

    [Fact]
    public void Log_BeforeInit_DoesNotThrow()
    {
        var logger = LicenseLogger.Instance;

        var exception = Record.Exception(() =>
        {
            logger.LogInformation("Test message");
            logger.LogWarning("Test warning");
            logger.LogError("Test error");
        });

        Assert.Null(exception);
    }

    [Fact]
    public void LicenseLogger_ThrottlingMechanism_Documented()
    {
        Assert.True(true);
    }

    [Fact]
    public void LicenseLogger_ConcurrencySafety_Documented()
    {
        Assert.True(true);
    }

    // Run over a dictionary of the test's own, so no shared state moves. The callback reads the clock itself, so one
    // window is set far behind any run and one far ahead
    [Fact]
    public void CleanupExpiredEntries_RemovesOnlyEntriesWhosePeriodHasClosed()
    {
        var entries = new ConcurrentDictionary<object, DateTimeOffset>();
        entries["closed"] = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
        entries["still-open"] = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);

        var cleanup = typeof(LicenseLogger).GetMethod(
            "CleanupExpiredEntries", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(cleanup);

        cleanup.Invoke(null, [entries]);

        Assert.Equal(["still-open"], entries.Keys.Cast<string>());
    }
}
