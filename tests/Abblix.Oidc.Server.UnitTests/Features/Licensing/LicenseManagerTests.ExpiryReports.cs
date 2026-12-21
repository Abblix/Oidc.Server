// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;

using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

public partial class LicenseManagerTests
{
    // A fixed instant, so the day counts in records are the ones arranged, not whatever the clock reads
    private static readonly DateTimeOffset Moment = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private static License LicenseAround(int notBefore, int expiresAt, int? gracePeriod = null)
        => new()
        {
            NotBefore = Moment.AddDays(notBefore),
            ExpiresAt = Moment.AddDays(expiresAt),
            GracePeriod = gracePeriod.HasValue ? Moment.AddDays(gracePeriod.Value) : null,
        };

    // One license on purpose: with two, the record is also reached through the grace-period search,
    // a path a single license never takes
    [Fact]
    public void GenerateActiveLicense_OneExpiredLicense_RecordsTheExpiry()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(notBefore: -30, expiresAt: -10, gracePeriod: -5));

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.Null(manager.GenerateActiveLicense(Moment));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        var record = Assert.Single(records.Entries);
        Assert.Equal(LogEvents.Licensing.LicenseManager.LicenseExpired, record.EventId.Id);
        Assert.Equal(LogLevel.Critical, record.Level);

        // The count of days is what tells an operator whether this started ten minutes or ten weeks ago,
        // and it is computed rather than carried, so it is worth reading out of the message.
        Assert.Contains("10 days ago", record.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void GenerateActiveLicense_ExpiredLicenseBesideAnActiveOne_DoesNotRaiseTheActiveLimits()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-30, -10, -5) with { ClientLimit = 1000, IssuerLimit = 1000 });
        manager.AddLicense(LicenseAround(-1, 10) with { ClientLimit = 5, IssuerLimit = 1 });

        TestLicense.ClearLogThrottle();
        var active = manager.GenerateActiveLicense(Moment);

        Assert.NotNull(active);
        Assert.Equal(5, active.ClientLimit);
        Assert.Equal(1, active.IssuerLimit);
    }

    // Licenses are held sorted by start, so the expired one starts after the grace one for the search to reach it
    [Fact]
    public void GenerateActiveLicense_ExpiredLicenseAfterOneInGrace_DoesNotLendItsLimits()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, -3, gracePeriod: 5) with { ClientLimit = 5, IssuerLimit = 1 });
        manager.AddLicense(LicenseAround(-10, -1) with { ClientLimit = 1000, IssuerLimit = 1000 });

        TestLicense.ClearLogThrottle();
        var active = manager.GenerateActiveLicense(Moment);

        Assert.NotNull(active);
        Assert.Equal(5, active.ClientLimit);
        Assert.Equal(1, active.IssuerLimit);
    }

    // The expired license in the middle makes the search walk far enough to meet the future one
    [Fact]
    public void GenerateActiveLicense_FutureLicenseBeyondAnExpiredOne_DoesNotLendItsLimits()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, -3, gracePeriod: 5) with { ClientLimit = 5, IssuerLimit = 1 });
        manager.AddLicense(LicenseAround(-15, -1) with { ClientLimit = 10, IssuerLimit = 10 });
        manager.AddLicense(LicenseAround(2, 100) with { ClientLimit = 1000, IssuerLimit = 1000 });

        TestLicense.ClearLogThrottle();
        var active = manager.GenerateActiveLicense(Moment);

        Assert.NotNull(active);
        Assert.Equal(5, active.ClientLimit);
        Assert.Equal(1, active.IssuerLimit);
    }

    // The expiry record says service will be affected, which is untrue while a valid license is in force
    [Fact]
    public void GenerateActiveLicense_SupersededLicensesBesideAnActiveOne_AreNotReported()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-40, -30) with { ClientLimit = 1 });
        manager.AddLicense(LicenseAround(-30, -20) with { ClientLimit = 2 });
        manager.AddLicense(LicenseAround(-20, -3, gracePeriod: -1) with { ClientLimit = 3 });
        manager.AddLicense(LicenseAround(-1, 30) with { ClientLimit = 50 });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            var active = manager.GenerateActiveLicense(Moment);
            Assert.NotNull(active);
            Assert.Equal(50, active.ClientLimit);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.DoesNotContain(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpired);
    }

    // A host loads licenses one at a time, so every insert but the last sees a partial list and must not report
    // a fallback that a later insert undoes
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AddLicense_LoadingLicenses_ReportsNothing(bool oldestFirst)
    {
        var superseded = new[]
        {
            LicenseAround(-40, -30) with { ClientLimit = 1 },
            LicenseAround(-30, -20) with { ClientLimit = 2 },
            LicenseAround(-20, -3, gracePeriod: -1) with { ClientLimit = 3 },
        };
        var renewal = LicenseAround(-1, 30) with { ClientLimit = 50 };
        var arriving = oldestFirst ? [..superseded, renewal] : new[] { renewal }.Concat(superseded).ToArray();

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        var manager = new LicenseManager();
        try
        {
            foreach (var license in arriving)
                manager.AddLicense(license);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.DoesNotContain(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpired);

        // The control on the arrangement itself: without it the silence above would also hold over a
        // manager that never took the licenses in, which is silent for a reason nobody wants.
        var active = manager.GenerateActiveLicense(Moment);
        Assert.NotNull(active);
        Assert.Equal(50, active.ClientLimit);
    }

    // The record is throttled per license value and status, so licenses of distinct terms are reported apart
    [Fact]
    public void GenerateActiveLicense_SeveralExpiredAndNothingInForce_ReportsEach()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-40, -30) with { ClientLimit = 1 });
        manager.AddLicense(LicenseAround(-30, -20) with { ClientLimit = 2 });
        manager.AddLicense(LicenseAround(-20, -3, gracePeriod: -1) with { ClientLimit = 3 });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.Null(manager.GenerateActiveLicense(Moment));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        var expiries = records.Entries
            .Where(entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpired)
            .ToList();

        Assert.Equal(3, expiries.Count);
    }

    // Dated from the wall clock, which AddLicense reads: dated from Moment, the license would be expired at insert
    // and silent for the wrong reason
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AddLicense_GraceLicenseBesideItsRenewal_ReportsNothing(bool oldestFirst)
    {
        var inGrace = CreateLicense(notBefore: -20, expiresAt: -3, gracePeriod: 5) with { ClientLimit = 5 };
        var renewal = CreateLicense(notBefore: -1, expiresAt: 60) with { ClientLimit = 50 };
        var arriving = oldestFirst ? new[] { inGrace, renewal } : [renewal, inGrace];

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        var manager = new LicenseManager();
        try
        {
            foreach (var license in arriving)
                manager.AddLicense(license);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.DoesNotContain(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseInGracePeriod);

        // The control on the arrangement: without it the silence above would also hold over a manager that
        // took no licenses in, which is silent for a reason nobody wants.
        var active = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());
        Assert.NotNull(active);
        Assert.Equal(50, active.ClientLimit);
    }

    [Fact]
    public void GenerateActiveLicense_GraceLicenseWithNoRenewal_ReportsIt()
    {
        var manager = new LicenseManager();
        manager.AddLicense(CreateLicense(notBefore: -20, expiresAt: -3, gracePeriod: 5) with { ClientLimit = 5 });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            var active = manager.GenerateActiveLicense(TimeProvider.System.GetUtcNow());
            Assert.NotNull(active);
            Assert.Equal(5, active.ClientLimit);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        var record = Assert.Single(records.Entries);
        Assert.Equal(LogEvents.Licensing.LicenseManager.LicenseInGracePeriod, record.EventId.Id);
        Assert.Equal(LogLevel.Error, record.Level);
    }

    // The renewal starts before the current license expires, as a gap would be an interruption worth the warning
    [Fact]
    public void GenerateActiveLicense_ExpiringSoonWithARenewalAlreadyLoaded_SaysNothing()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, 10) with { ClientLimit = 5 });
        manager.AddLicense(LicenseAround(5, 100) with { ClientLimit = 50 });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            var active = manager.GenerateActiveLicense(Moment);
            Assert.NotNull(active);
            Assert.Equal(5, active.ClientLimit);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.DoesNotContain(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpiringSoon);
    }

    [Fact]
    public void GenerateActiveLicense_ExpiringSoonWithARenewalStartingAfterTheGap_SaysSo()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, 10) with { ClientLimit = 5 });
        manager.AddLicense(LicenseAround(15, 100) with { ClientLimit = 50 });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.NotNull(manager.GenerateActiveLicense(Moment));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        var record = Assert.Single(records.Entries);
        Assert.Equal(LogEvents.Licensing.LicenseManager.LicenseExpiringSoon, record.EventId.Id);
    }

    // The cases: the successor ends before the current license, ends before its own start, or ends at the same instant
    [Theory]
    [InlineData(8)]
    [InlineData(3)]
    [InlineData(10)]
    public void GenerateActiveLicense_SuccessorThatDoesNotOutliveTheCurrentOne_SaysSo(int successorExpiresAt)
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, 10) with { ClientLimit = 5 });
        manager.AddLicense(LicenseAround(5, successorExpiresAt) with { ClientLimit = 50 });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.NotNull(manager.GenerateActiveLicense(Moment));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.Contains(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpiringSoon);
    }

    [Fact]
    public void GenerateActiveLicense_PerpetualSuccessor_SaysNothing()
    {
        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, 10) with { ClientLimit = 5 });
        manager.AddLicense(
            new License
            {
                NotBefore = Moment.AddDays(5),
                ExpiresAt = null,
                ClientLimit = 50,
            });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.NotNull(manager.GenerateActiveLicense(Moment));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.DoesNotContain(
            records.Entries,
            entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpiringSoon);
    }

    // A license is active at both endpoints, so a successor starting at that instant leaves no moment uncovered
    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public void GenerateActiveLicense_SuccessorAtTheBoundary_SpeaksOnlyWhenAMomentIsUncovered(
        int ticksAfterTheExpiry,
        bool expectsWarning)
    {
        var expiresAt = Moment.AddDays(10);

        var manager = new LicenseManager();
        manager.AddLicense(LicenseAround(-20, 10) with { ClientLimit = 5 });
        manager.AddLicense(
            new License
            {
                NotBefore = expiresAt.AddTicks(ticksAfterTheExpiry),
                ExpiresAt = Moment.AddDays(100),
                ClientLimit = 50,
            });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.NotNull(manager.GenerateActiveLicense(Moment));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        Assert.Equal(
            expectsWarning,
            records.Entries.Any(
                entry => entry.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseExpiringSoon));
    }
}
