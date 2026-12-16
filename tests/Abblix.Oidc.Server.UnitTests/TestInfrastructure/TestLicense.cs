// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections;
using System.Reflection;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using Abblix.Oidc.Server.Features.Licensing;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// The suite runs under a real license loaded as a deployment loads one: a lifted limit tests a product that does not
// ship. A module initializer, as LicenseChecker keeps process-wide statics that every test shares
internal static class TestLicense
{
    // The license recognizes only this issuer and its http form; any other is refused, which is correct behavior
    public const string Issuer = "https://auth.example.com";

    private const string ResourceName = "Abblix.Oidc.Server.UnitTests.Resources.test-license.jwt";

    // Resets the process-wide statics and reinstalls the test license, removing no limit. Reached in from here, as a
    // reset that only tests need does not belong in a shipped assembly
    internal static void ResetChecker()
    {
        ClearChecker();
        Install();
    }

    // Licenses accumulate and a whitelist refuses an unknown issuer before any count, so a test of the issuer limit
    // has to start from an empty checker
    internal static void ClearChecker()
    {
        var checker = typeof(LicenseChecker);
        const BindingFlags Statics = BindingFlags.NonPublic | BindingFlags.Static;

        checker.GetField("_knownClientIds", Statics)!.SetValue(null, null);
        checker.GetField("_knownIssuers", Statics)!.SetValue(null, null);
        ClearLicenses();
    }

    // What the checker has counted is kept
    private static void ClearLicenses()
    {
        const BindingFlags Statics = BindingFlags.NonPublic | BindingFlags.Static;
        const BindingFlags Instances = BindingFlags.NonPublic | BindingFlags.Instance;

        // The manager itself is readonly, so its contents are emptied rather than the instance replaced.
        var manager = typeof(LicenseChecker).GetField("LicenseManager", Statics)!.GetValue(null)!;
        var managerType = manager.GetType();
        if (managerType.GetField("_licenses", Instances)!.GetValue(manager) is IList licenses)
            licenses.Clear();

        managerType.GetField("_currentLicense", Instances)!.SetValue(manager, null);
    }

    // Names no issuer, the only arrangement in which the count is consulted. The period is fixed and wide, as the
    // checker reads the clock itself and cannot be driven from here
    internal static void InstallWithIssuerLimit(int issuerLimit)
    {
        ClearChecker();
        LicenseChecker.AddLicense(new License
        {
            IssuerLimit = issuerLimit,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });
    }

    // As when a running server's license narrows or expires: what it has counted is kept
    internal static void ReplaceWithIssuerLimit(int issuerLimit)
    {
        ClearLicenses();
        LicenseChecker.AddLicense(new License
        {
            IssuerLimit = issuerLimit,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });
    }

    // The process-wide throttle holds one window per key, so the first test to hit a limit consumes the only record and
    // later tests see the same silence as a decision never reported
    internal static void ClearLogThrottle()
    {
        const BindingFlags Instances = BindingFlags.NonPublic | BindingFlags.Instance;

        var logger = LicenseLogger.Instance;
        var times = logger.GetType().GetField("_nextAllowedTimes", Instances)!.GetValue(logger);

        // A ConcurrentDictionary of an internal key type, so it is emptied through the non-generic interface.
        ((IDictionary)times!).Clear();
    }

    [ModuleInitializer]
    internal static void Install()
    {
        var assembly = typeof(TestLicense).Assembly;

        using var stream = assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException(
                $"The test licence is missing from the assembly as '{ResourceName}'. "
                + $"Embedded resources present: {string.Join(", ", assembly.GetManifestResourceNames())}");

        using var reader = new StreamReader(stream, Encoding.UTF8);

        // Blocking on purpose: a module initializer cannot await, and nothing may observe LicenseChecker before
        // the license is in place - a check that runs first would be answered by the free license instead.
        LicenseLoader.LoadAsync(reader.ReadToEnd()).GetAwaiter().GetResult();
    }
}
