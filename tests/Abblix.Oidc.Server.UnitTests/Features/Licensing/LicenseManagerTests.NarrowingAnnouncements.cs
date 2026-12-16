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

using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

public partial class LicenseManagerTests
{
    // A covering successor silences the expiring-soon record, so this one is the only notice that limits drop
    [Fact]
    public void A_renewal_granting_fewer_clients_is_announced_with_the_day_it_takes_over()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ClientLimit = 500,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ClientLimit = 5,
        });

        var records = Report(manager, utcNow);

        var record = Assert.Single(records);
        Assert.Equal(LogEvents.Licensing.LicenseManager.RenewalGrantsLess, record.EventId.Id);
        Assert.Equal(LogLevel.Warning, record.Level);

        // The DIRECTION, not merely both numbers: "500" contains "5", so asserting each in turn passes
        // on a message that reads 5 -> 500 and announces a renewal that grants more as a loss.
        Assert.Contains("clients 500 -> 5", record.Message, StringComparison.Ordinal);

        // The day is the expiry of the license in force, not the successor's own
        Assert.Contains(
            utcNow.AddDays(10).ToString("R"), record.Message, StringComparison.Ordinal);
    }

    // A missing limit means unbounded, so naming one is the largest narrowing, which a number-only comparison misses
    [Fact]
    public void A_renewal_naming_a_limit_where_there_was_none_is_announced()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License { NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(10) });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ClientLimit = 5,
        });

        var record = Assert.Single(Report(manager, utcNow));

        Assert.Equal(LogEvents.Licensing.LicenseManager.RenewalGrantsLess, record.EventId.Id);
        Assert.Contains("unbounded", record.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_renewal_dropping_an_issuer_names_the_issuer()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ValidIssuers = ["https://one.example.com", "https://two.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ValidIssuers = ["https://one.example.com"],
        });

        var records = Report(manager, utcNow);

        var record = Assert.Single(records);
        Assert.Equal(LogEvents.Licensing.LicenseManager.RenewalGrantsLess, record.EventId.Id);
        Assert.Contains("https://two.example.com", record.Message, StringComparison.Ordinal);
    }


    // What a deployment may do is the merge of all active licenses, so the successor starting first is not enough
    [Fact]
    public void A_third_license_covering_the_day_is_counted_too()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(10), ClientLimit = 500,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5), ExpiresAt = utcNow.AddDays(400), ClientLimit = 5,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(6), ExpiresAt = utcNow.AddDays(400), ClientLimit = 1000,
        });

        Assert.Empty(Report(manager, utcNow));
    }

    [Fact]
    public void An_issuer_another_active_license_still_carries_is_not_announced_as_lost()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ValidIssuers = ["https://a.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(400),
            ValidIssuers = ["https://a.example.com", "https://b.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(800),
            ValidIssuers = ["https://b.example.com"],
        });

        var announced = Report(manager, utcNow)
            .Where(record => record.EventId.Id == LogEvents.Licensing.LicenseManager.RenewalGrantsLess)
            .ToArray();

        // On the day the first license expires the issuer is still carried. Its loss when the second expires is true,
        // so the filter is by day rather than by content
        Assert.DoesNotContain(announced, record =>
            record.Message.Contains(utcNow.AddDays(10).ToString("R"), StringComparison.Ordinal));
    }

    [Fact]
    public void A_renewal_with_a_lower_issuer_limit_is_announced()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(10), IssuerLimit = 9,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5), ExpiresAt = utcNow.AddDays(400), IssuerLimit = 2,
        });

        var record = Assert.Single(Report(manager, utcNow));

        Assert.Contains("issuers 9 -> 2", record.Message, StringComparison.Ordinal);
    }

    // The record names the set to come, as a license accepting every issuer cannot say which the deployment used
    [Fact]
    public void A_renewal_naming_an_issuer_set_where_there_was_none_names_the_set()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License { NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(10) });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ValidIssuers = ["https://only.example.com"],
        });

        var record = Assert.Single(Report(manager, utcNow));

        Assert.Contains("https://only.example.com", record.Message, StringComparison.Ordinal);

        // The day the successor starts, not the expiry: merged with a license naming none, its issuer set applies from
        // then, and the checker refuses every other issuer
        Assert.Contains(utcNow.AddDays(5).ToString("R"), record.Message, StringComparison.Ordinal);
    }


    [Fact]
    public void A_loss_before_the_next_expiry_is_announced_on_its_own_day()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(10), ClientLimit = 500,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(5), ClientLimit = 1000,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(6), ExpiresAt = utcNow.AddDays(400), ClientLimit = 500,
        });

        var record = Assert.Single(
            Report(manager, utcNow),
            r => r.EventId.Id == LogEvents.Licensing.LicenseManager.RenewalGrantsLess);

        // Day 5 plus a tick is when the thousand-client license leaves the merge. Day 10 is when the
        // other one does, and by then nothing changes.
        Assert.Contains(utcNow.AddDays(5).ToString("R"), record.Message, StringComparison.Ordinal);
        Assert.Contains("clients 1000 -> 500", record.Message, StringComparison.Ordinal);
    }

    // The comparison is with what is held today: a right granted and withdrawn later is not yet a loss
    [Fact]
    public void A_right_not_held_today_is_not_announced_as_a_loss_today()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ValidIssuers = ["https://a.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ValidIssuers = ["https://a.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(6),
            ExpiresAt = utcNow.AddDays(10),
            ValidIssuers = ["https://x.example.com"],
        });

        Assert.DoesNotContain(
            Report(manager, utcNow),
            r => r.EventId.Id == LogEvents.Licensing.LicenseManager.RenewalGrantsLess);
    }

    // A merge allocates a fresh issuer set and License compares it by reference, so the throttle key is built from
    // values
    [Fact]
    public void The_record_is_throttled_across_repeated_consults()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ValidIssuers = ["https://a.example.com", "https://b.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(400),
            ValidIssuers = ["https://a.example.com"],
        });

        TestLicense.ClearLogThrottle();
        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            for (var consult = 0; consult < 20; consult++)
            {
                manager.ReportLoadedLicenses(utcNow);
            }
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        var announced = records.Entries
            .Count(r => r.EventId.Id == LogEvents.Licensing.LicenseManager.RenewalGrantsLess);

        Assert.Equal(1, announced);
    }

    // A license in grace is past its term, so the end of its grace is no coming narrowing. The grace record is read
    // too, so that silence is not mistaken for no records at all
    [Fact]
    public void The_end_of_a_grace_period_is_not_announced_as_a_narrowing()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-30),
            ExpiresAt = utcNow.AddDays(-1),
            GracePeriod = utcNow.AddDays(10),
            ClientLimit = 500,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-30),
            ExpiresAt = utcNow.AddDays(-1),
            GracePeriod = utcNow.AddDays(30),
            ClientLimit = 5,
        });

        var records = Report(manager, utcNow);

        Assert.Contains(
            records,
            r => r.EventId.Id == LogEvents.Licensing.LicenseManager.LicenseInGracePeriod);

        Assert.DoesNotContain(
            records,
            r => r.EventId.Id == LogEvents.Licensing.LicenseManager.RenewalGrantsLess);
    }

    // A day with no license in force is a fall to the free tier, which the expiry record already announces
    [Fact]
    public void Nothing_is_announced_past_a_moment_with_no_license_in_force()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1), ExpiresAt = utcNow.AddDays(10), ClientLimit = 500,
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(50), ExpiresAt = utcNow.AddDays(400), ClientLimit = 5,
        });

        var records = Report(manager, utcNow)
            .Where(r => r.EventId.Id == LogEvents.Licensing.LicenseManager.RenewalGrantsLess)
            .ToArray();

        // The control: this arrangement DOES produce records, so an empty result here is about the
        // narrowing record specifically and not about a reporter that said nothing at all.
        Assert.NotEmpty(Report(manager, utcNow));

        Assert.Empty(records);
    }

    // A license file gives only offset zero, but License and AddLicense are public, so a host may supply any offset
    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(-5)]
    public void A_maximal_expiry_in_any_offset_does_not_fault(int offsetHours)
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var offset = TimeSpan.FromHours(offsetHours);

        // East of Greenwich the maximal clock time is constructible and the maximal instant is not; west of it the
        // reverse
        var maximal = offsetHours < 0
            ? DateTimeOffset.MaxValue.ToOffset(offset)
            : new DateTimeOffset(DateTime.MaxValue.Ticks, offset);

        // The control on each row, said as what must be PRESENT rather than as which offsets to skip: a
        // row is only about one half of the bound if the OTHER half admits its value.
        Assert.True(offsetHours <= 0 || maximal < DateTimeOffset.MaxValue);
        Assert.True(offsetHours >= 0 || maximal.DateTime < DateTime.MaxValue);

        var manager = new LicenseManager();
        manager.AddLicense(new License { NotBefore = utcNow.AddDays(-1), ExpiresAt = maximal });

        Assert.Null(Record.Exception(() => Report(manager, utcNow)));
    }

    // The other side of the guard: both starts are past and the successor has no expiry, so the one record can only
    // come from this expiry
    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(-5)]
    public void A_late_but_representable_expiry_still_announces_its_narrowing(int offsetHours)
    {
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var offset = TimeSpan.FromHours(offsetHours);

        // One tick inside whichever maximum this offset can express, so BOTH halves of the bound admit
        // it: it is the last expiry the guard is supposed to let through.
        var late = offsetHours < 0
            ? DateTimeOffset.MaxValue.ToOffset(offset).AddTicks(-1)
            : new DateTimeOffset(DateTime.MaxValue.Ticks - 1, offset);

        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = now.AddDays(-1), ExpiresAt = late, ClientLimit = 500,
        });
        manager.AddLicense(new License { NotBefore = now.AddDays(-1), ClientLimit = 5 });

        var record = Assert.Single(Report(manager, now));

        Assert.Equal(LogEvents.Licensing.LicenseManager.RenewalGrantsLess, record.EventId.Id);
        Assert.Contains("clients 500 -> 5", record.Message, StringComparison.Ordinal);
        Assert.Contains(late.ToString("R"), record.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_maximal_expiry_with_a_perpetual_successor_does_not_fault()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1), ExpiresAt = DateTimeOffset.MaxValue, ClientLimit = 500,
        });
        manager.AddLicense(new License { NotBefore = utcNow.AddDays(5), ClientLimit = 5 });

        // Through the reporting entry: TryGetCurrentLicenseLimit never rescans a license cached that far ahead, so the
        // row would pass over a build that still throws
        Assert.Null(Record.Exception(() => manager.ReportLoadedLicenses(utcNow)));
    }

    [Fact]
    public void A_renewal_granting_more_says_nothing()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ClientLimit = 5,
            GracePeriod = utcNow.AddDays(40),
            ValidIssuers = ["https://one.example.com"],
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ClientLimit = 500,
            GracePeriod = utcNow.AddDays(401),
            ValidIssuers = ["https://one.example.com", "https://two.example.com"],
        });

        Assert.Empty(Report(manager, utcNow));
    }

    // A grace period changes nothing on the day the successor takes over, only after the successor itself expires
    [Fact]
    public void A_renewal_whose_only_narrowing_is_the_grace_period_says_nothing()
    {
        var utcNow = TimeProvider.System.GetUtcNow();
        var manager = new LicenseManager();
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(-1),
            ExpiresAt = utcNow.AddDays(10),
            ClientLimit = 500,
            GracePeriod = utcNow.AddDays(90),
        });
        manager.AddLicense(new License
        {
            NotBefore = utcNow.AddDays(5),
            ExpiresAt = utcNow.AddDays(400),
            ClientLimit = 500,
            GracePeriod = utcNow.AddDays(401),
        });

        Assert.Empty(Report(manager, utcNow));
    }

    // The throttle window is process-wide and a day long: uncleared, an earlier test would have taken the record
    private static IReadOnlyList<LogRecord> Report(LicenseManager manager, DateTimeOffset utcNow)
    {
        TestLicense.ClearLogThrottle();

        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            manager.ReportLoadedLicenses(utcNow);
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        return records.Entries;
    }
}
