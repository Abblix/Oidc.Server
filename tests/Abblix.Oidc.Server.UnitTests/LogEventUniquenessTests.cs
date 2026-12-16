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
using System.Reflection;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests;

// A log event id is unique across every package loaded into one process. Neither the compiler nor the LoggerMessage
// generator checks it, and a clash gives an operator alerting on the id two unrelated events
public class LogEventUniquenessTests
{
    [Fact]
    public void EveryLogEventIdIsDeclaredOnce()
    {
        var duplicates = EventIds()
            .GroupBy(entry => entry.Id)
            .Where(group => group.Count() > 1)
            .Select(group => $"{group.Key}: {string.Join(", ", group.Select(entry => entry.Name))}")
            .ToArray();

        Assert.Empty(duplicates);
    }

    // Packages and their first and last events are named rather than counted, so a walk stopping short fails while
    // adding an event needs no edit here
    [Fact]
    public void TheWalkReachesTheDeclaredEvents()
    {
        var found = EventIds();

        Assert.Contains(found, entry => entry.Id == LogEvents.Endpoints.JwtBearer.MissingAssertion);
        Assert.Contains(found, entry => entry.Id == LogEvents.RateLimiting.UnnamedSourceNotice.BudgetLeavesUncharged);
        Assert.True(found.Count > MinimumDeclaredEvents, $"The walk found only {found.Count} events");

        string[] packagesThatLog =
        [
            "Abblix.Jwt",
            "Abblix.Jwt.Azure",
            "Abblix.Jwt.Vault",
            "Abblix.Oidc.Server",
            "Abblix.Oidc.Server.AspNetCore",
            "Abblix.Oidc.Server.SharedSignals",
            "Abblix.SecurityEvents",
            "Abblix.SharedSignals",
        ];
        var walked = found.Select(entry => entry.Package).ToHashSet(StringComparer.Ordinal);
        Assert.All(packagesThatLog, package => Assert.Contains(package, walked));
    }

    // Far below the events declared, and far above what a walk that stopped at the first group finds
    private const int MinimumDeclaredEvents = 100;

    private static IReadOnlyList<(int Id, string Name, string Package)> EventIds()
    {
        var found = new List<(int, string, string)>();
        foreach (var assembly in BuiltAssemblies.Library)
        {
            var package = assembly.GetName().Name!;
            foreach (var type in assembly.GetTypes().Where(type => type is { Name: "LogEvents", DeclaringType: null }))
                Collect(type, package, $"{package}: ", found);
        }

        return found;
    }

    private static void Collect(Type type, string package, string prefix, List<(int, string, string)> found)
    {
        // Public fields only, so the private Base constants stay reusable across classes
        const BindingFlags Declared = BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly;

        foreach (var field in type.GetFields(Declared))
        {
            if (field is { IsLiteral: true, IsInitOnly: false } && field.FieldType == typeof(int))
                found.Add(((int)field.GetRawConstantValue()!, prefix + field.Name, package));
        }

        foreach (var nested in type.GetNestedTypes(BindingFlags.Public | BindingFlags.NonPublic))
        {
            Collect(nested, package, $"{prefix}{nested.Name}.", found);
        }
    }
}
