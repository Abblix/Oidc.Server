// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.RateLimiting;

public class UnnamedSourceNoticeTests
{
    [Fact]
    public void EachBudgetIsReportedOnce()
    {
        var recorded = new RecordingLoggerFactory();
        var notice = NoticeOver(recorded, new OidcOptions
        {
            AuthenticationFailureLimit = { PermitLimit = 5 },
        });

        notice.Report(CallerRateLimiters.AuthenticationFailures);
        notice.Report(CallerRateLimiters.AuthenticationFailures);
        notice.Report(CallerRateLimiters.Revocation);
        notice.Report(CallerRateLimiters.Revocation);

        Assert.Equal(
            [CallerRateLimiters.AuthenticationFailures, CallerRateLimiters.Revocation],
            recorded.Entries
                .Where(entry => entry.EventId.Id == LogEvents.RateLimiting.UnnamedSourceNotice.BudgetLeavesUncharged)
                .Select(entry => entry.Value("Budget")));
        Assert.All(recorded.Entries, entry => Assert.Equal(LogLevel.Warning, entry.Level));
    }

    [Fact]
    public void ABudgetThatIsOffIsNotReported()
    {
        var recorded = new RecordingLoggerFactory();
        var notice = NoticeOver(recorded, new OidcOptions
        {
            AuthenticationFailureLimit = { PermitLimit = null },
            CallerRateLimit = { PermitLimit = null },
        });

        notice.Report(CallerRateLimiters.AuthenticationFailures);
        notice.Report(CallerRateLimiters.Revocation);

        Assert.Empty(recorded.Entries);
    }

    // The two defaults differ, so a mix-up of which setting belongs to which budget shows.
    [Fact]
    public void WithTheDefaultSettings_OnlyTheRevocationBudgetIsReported()
    {
        var recorded = new RecordingLoggerFactory();
        var notice = NoticeOver(recorded, new OidcOptions());

        notice.Report(CallerRateLimiters.AuthenticationFailures);
        notice.Report(CallerRateLimiters.Revocation);

        Assert.Equal(
            [CallerRateLimiters.Revocation],
            recorded.Entries.Select(entry => entry.Value("Budget")));
    }

    [Theory]
    [InlineData(CallerRateLimiters.AuthenticationFailures, "failed client authentications")]
    [InlineData(CallerRateLimiters.Revocation, "revocation requests from public clients")]
    public void TheWarningNamesTheRequestsLeftUncharged(string budget, string uncharged)
    {
        var recorded = new RecordingLoggerFactory();
        NoticeOver(recorded, new OidcOptions { AuthenticationFailureLimit = { PermitLimit = 5 } }).Report(budget);

        Assert.Equal(uncharged, Assert.Single(recorded.Entries).Value("Uncharged"));
    }

    [Fact]
    public void ABudgetNotCountedPerAddressIsRefused()
        => Assert.Throws<ArgumentOutOfRangeException>(
            () => NoticeOver(new RecordingLoggerFactory(), new OidcOptions()).Report(CallerRateLimiters.Introspection));

    private static UnnamedSourceNotice NoticeOver(RecordingLoggerFactory recorded, OidcOptions options)
        => new(new Logger<UnnamedSourceNotice>(recorded), Options.Create(options));
}
