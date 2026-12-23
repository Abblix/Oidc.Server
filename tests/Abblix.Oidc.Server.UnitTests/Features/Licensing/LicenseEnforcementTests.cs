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
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

/// <summary>
/// Exercises the enforcement decisions by calling <see cref="LicenseChecker"/> itself.
/// </summary>
/// <remarks>
/// These replace an earlier set that never called the product. Those built their own dictionary of seen
/// issuers, re-computed the comparison the checker makes, and asserted the re-computation
/// (<c>var shouldThrow = license.IssuerLimit &lt; knownIssuers.Count; Assert.True(shouldThrow)</c>). That form
/// asserts arithmetic: it stays green if the enforcement is deleted outright, while reading as coverage and so
/// discouraging anyone from looking again.
///
/// Each test starts from a known point and the class does not run beside others, because the checker keeps what
/// it has seen in process-wide statics. Without that, a limit is reachable only by whichever test happens to
/// run first.
/// </remarks>
[Collection(nameof(LicenseEnforcementTests))]
[CollectionDefinition(nameof(LicenseEnforcementTests), DisableParallelization = true)]
public sealed class LicenseEnforcementTests : IDisposable
{
    private const string UnlicensedIssuer = "https://second-issuer.example.com";

    public LicenseEnforcementTests() => TestLicense.ResetChecker();

    /// <summary>Leaves the assembly's licence in place for everything that runs afterwards.</summary>
    public void Dispose() => TestLicense.ResetChecker();

    [Fact]
    public void The_issuer_the_licence_names_is_accepted()
    {
        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));
    }

    [Fact]
    public void An_issuer_the_licence_does_not_name_is_refused()
    {
        // The whitelist is what ties a licence to the deployment it was issued for. Without it, a licence file
        // works wherever it is copied.
        Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
    }

    [Fact]
    public void An_issuer_the_licence_does_not_name_is_refused_every_time()
    {
        // Refused on every call, not only the first. A rule that stops applying once it has been reported is
        // not a rule: the caller only has to ask again, and a retry policy does that without anyone deciding
        // to. Asserted separately from the single-call case because a single call cannot tell the two apart.
        for (var attempt = 0; attempt < 5; attempt++)
        {
            Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
        }
    }

    [Fact]
    public void An_issuer_beyond_the_licensed_count_is_refused_every_time()
    {
        // A licence that caps the number of issuers without naming them, which is the only arrangement under
        // which the count is ever consulted: a licence that names its issuers refuses an unknown one on the
        // name, before anything is counted. Written this way after the first attempt, which reused the
        // assembly's licence, turned out to exercise the whitelist while claiming to test the count.
        ArrangeLicenceThatCountsIssuers();

        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));

        // Every call, not only the first. A limit that stops applying once it has been reported is not a
        // limit: the caller only has to ask again, and a retry policy does that without anyone deciding to.
        for (var attempt = 0; attempt < 5; attempt++)
        {
            Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
        }
    }

    /// <summary>
    /// The issuer beyond the count is the one refused, and an issuer served within the limit keeps being served.
    /// </summary>
    [Fact]
    public void An_issuer_within_the_licensed_count_is_still_served_after_one_beyond_it_asked()
    {
        ArrangeLicenceThatCountsIssuers();
        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));

        Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));

        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));
    }

    /// <summary>
    /// A license narrowing under the issuers already served leaves the deployment beyond its terms, and every issuer
    /// is refused, the ones counted before included.
    /// </summary>
    [Fact]
    public void Issuers_served_under_a_license_that_narrows_beneath_them_are_all_refused()
    {
        ArrangeLicenceThatCountsIssuers(issuerLimit: 2);
        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));
        Assert.Equal(UnlicensedIssuer, LicenseChecker.CheckIssuer(UnlicensedIssuer));

        TestLicense.ClearLicenses();
        LicenseChecker.AddLicense(LicenceThatCountsIssuers(issuerLimit: 1));

        Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(TestLicense.Issuer));
        Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
    }

    /// <summary>
    /// Issuers asking at once for the last place under the limit take it one at a time, so exactly one is served.
    /// </summary>
    [Fact]
    public async Task Issuers_asking_at_once_for_the_last_place_are_served_one()
    {
        for (var round = 0; round < ConcurrentRounds; round++)
        {
            ArrangeLicenceThatCountsIssuers();

            var served = await AskAtOnceAsync(8, index =>
            {
                try
                {
                    LicenseChecker.CheckIssuer($"https://issuer-{index}.example.com");
                    return true;
                }
                catch (InvalidOperationException)
                {
                    return false;
                }
            });

            Assert.Equal(1, served);
        }
    }

    /// <summary>
    /// Clients arriving together as the first ones are all counted, so the next one finds the margin already spent.
    /// </summary>
    [Fact]
    public async Task Clients_arriving_together_as_the_first_ones_are_all_counted()
    {
        for (var round = 0; round < ConcurrentRounds; round++)
        {
            TestLicense.ClearChecker();
            LicenseChecker.AddLicense(new License
            {
                ClientLimit = 2,
                NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
                ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
            });

            var served = await AskAtOnceAsync(
                3, index => new ClientInfo($"client-{index}").CheckClientLicense() is not null);

            Assert.Equal(3, served);
            Assert.Null(new ClientInfo("one-client-too-many").CheckClientLicense());
        }
    }

    private const int ConcurrentRounds = 200;

    /// <summary>
    /// Runs <paramref name="ask"/> on that many threads released together, and answers how many were served.
    /// </summary>
    private static async Task<int> AskAtOnceAsync(int asking, Func<int, bool> ask)
    {
        using var start = new Barrier(asking);
        var answers = await Task.WhenAll(Enumerable.Range(0, asking).Select(index => Task.Run(() =>
        {
            start.SignalAndWait(TestContext.Current.CancellationToken);
            return ask(index);
        })));
        return answers.Count(served => served);
    }

    [Fact]
    public void A_client_is_accepted_while_the_licence_sets_no_client_limit()
    {
        // The assembly licence carries no client_limit, so clients are unbounded. Worth pinning: were a later
        // licence to introduce one, the whole suite would start tripping it, and the failure would look like
        // anything except a change of licence terms.
        var client = new ClientInfo("some-client");

        Assert.Same(client, client.CheckClientLicense());
    }

    [Fact]
    public void An_installation_running_before_a_licence_is_supplied_serves_one_issuer_and_refuses_the_second()
    {
        // The one limit the free tier has. Its sibling below pins the client half of the same fallback, and
        // that asymmetry is how this went missing: every other test reaching CheckIssuer either runs under the
        // assembly licence, and so is refused on the whitelist before anything is counted, or supplies a
        // licence of its own carrying the limit. None of them asks the fallback what it allows, so the
        // constant could be deleted outright with the whole suite still green - measured, not assumed.
        ArrangeInstallationWithNoLicence();

        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));

        // Every time, not only the first: a limit that stops applying once reported is not a limit.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
        }
    }

    [Fact]
    public void The_refusal_past_the_issuer_limit_is_recorded()
    {
        // The refusal is covered by the test above; this covers the record of it, which an operator's
        // alerting is built on. It went untested for a mechanical reason worth stating: the throttle window
        // is process-wide and fifteen minutes long, so whichever test reached the limit first consumed the
        // only record any test could observe, and every later one found the decision taken in silence.
        //
        // On a licence of its own rather than on the unlicensed fallback, so that this test and the fallback
        // test fail for different reasons: removing the fallback's limit must not be able to take this one
        // down with it, or the two stop measuring two things.
        ArrangeLicenceThatCountsIssuers();
        TestLicense.ClearLogThrottle();

        var records = new RecordingLoggerFactory();
        LicenseLogger.Instance.Init(records);
        try
        {
            Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckIssuer(TestLicense.Issuer));
            Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }

        var record = Assert.Single(records.Entries);
        Assert.Equal(LogEvents.Licensing.LicenseChecker.IssuerLimitExceeded, record.EventId.Id);
        Assert.Equal(LogLevel.Error, record.Level);

        // The message carries what an operator needs to act: which issuers hold the places and which one was refused.
        Assert.Contains(UnlicensedIssuer, record.Message, StringComparison.Ordinal);
        Assert.Contains(TestLicense.Issuer, record.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Puts the checker where an installation is before any licence has been supplied.
    /// </summary>
    /// <remarks>
    /// The assembly installs its licence before the first test runs, so reaching the state a deployment
    /// starts in means removing it. That state is the subject of the two tests below rather than a
    /// convenience for them: it is the only state in which the fallback is ever consulted.
    /// </remarks>
    private static void ArrangeInstallationWithNoLicence() => TestLicense.ClearChecker();

    /// <summary>
    /// Puts the checker on a licence that caps the number of issuers and names none of them, which is the
    /// only arrangement under which that count is ever consulted.
    /// </summary>
    /// <remarks>
    /// A licence that names its issuers refuses an unknown one on the name, before anything is counted, and
    /// licences accumulate rather than replace one another - so the assembly's licence and its whitelist have
    /// to go before this one is added. That is the whole reason a test of the count reaches into the
    /// checker's state at all, and saying it once here keeps it out of the test bodies, which then read as
    /// what they need rather than as how the statics are arranged.
    ///
    /// The period is stated as fixed instants rather than read from the clock: the checker reads the clock
    /// itself and cannot be driven from here, so the licence is simply made wide enough to cover any run.
    /// </remarks>
    private static void ArrangeLicenceThatCountsIssuers(int issuerLimit = 1)
    {
        TestLicense.ClearChecker();
        LicenseChecker.AddLicense(LicenceThatCountsIssuers(issuerLimit));
    }

    private static License LicenceThatCountsIssuers(int issuerLimit) => new()
    {
        IssuerLimit = issuerLimit,
        NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
        ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
    };

    [Fact]
    public void An_installation_running_before_a_licence_is_supplied_still_serves_every_client()
    {
        // The terms meter company size and production issuers, never client applications, so the fallback an
        // installation runs on before any licence is supplied must not count clients either. Written against
        // the fallback itself - no licence is added after the clear - because that is the only state in which
        // it is ever consulted, and a licence carrying no client limit would pass whatever the fallback said.
        ArrangeInstallationWithNoLicence();

        for (var index = 0; index < 20; index++)
        {
            var client = new ClientInfo($"unlicensed-client-{index}");
            Assert.Same(client, client.CheckClientLicense());
        }
    }

    [Fact]
    public void A_client_far_beyond_the_licensed_count_is_turned_away()
    {
        // The client limit is not refused at the limit but at a margin above it, so an operator who has grown
        // slightly past their terms keeps serving while being told. Past the margin the client is turned away
        // outright - the checker answers null and the caller treats it as an unknown client.
        TestLicense.ClearChecker();
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = 2,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });

        // Within the margin: recorded and served, which is the tolerance the margin exists to give.
        for (var index = 0; index < 3; index++)
        {
            var tolerated = new ClientInfo($"client-{index}");
            Assert.Same(tolerated, tolerated.CheckClientLicense());
        }

        // Past it: a client never seen before is refused, every time it asks.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            Assert.Null(new ClientInfo("one-client-too-many").CheckClientLicense());
        }
    }

    [Fact]
    public void A_client_already_known_is_still_served_once_the_margin_is_passed()
    {
        // The refusal applies to clients the deployment has not served before. One already in use keeps
        // working, so exceeding the terms degrades the ability to add clients rather than breaking the ones
        // already relying on it.
        TestLicense.ClearChecker();
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = 2,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });

        for (var index = 0; index < 3; index++)
        {
            _ = new ClientInfo($"established-{index}").CheckClientLicense();
        }

        Assert.Null(new ClientInfo("newcomer").CheckClientLicense());

        var established = new ClientInfo("established-0");
        Assert.Same(established, established.CheckClientLicense());
    }

    [Fact]
    public void A_reporting_failure_does_not_change_the_decision()
    {
        // Enforcement must not depend on reporting succeeding. The logger written through here is a
        // process-wide singleton whose underlying logger is rebound by every host that starts and released by
        // none, so it can be left pointing at a provider that is gone - which throws on write. Were that
        // allowed to escape, the licence decision would be replaced by an unrelated exception from the logging
        // stack, and the request would fail for a reason having nothing to do with the licence.
        LicenseLogger.Instance.Init(new ThrowingLoggerFactory());
        try
        {
            Assert.Throws<InvalidOperationException>(() => LicenseChecker.CheckIssuer(UnlicensedIssuer));
        }
        finally
        {
            LicenseLogger.Instance.Init(NullLoggerFactory.Instance);
        }
    }

    /// <summary>A factory whose loggers fail on write, standing in for one whose provider has been disposed.</summary>
    private sealed class ThrowingLoggerFactory : ILoggerFactory
    {
        public ILogger CreateLogger(string categoryName) => new ThrowingLogger();

        public void AddProvider(ILoggerProvider provider)
        {
        }

        public void Dispose()
        {
        }

        private sealed class ThrowingLogger : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
                => throw new ObjectDisposedException("the provider this logger came from is gone");
        }
    }
}
