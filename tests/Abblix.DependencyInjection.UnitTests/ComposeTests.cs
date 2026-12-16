// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System;
using Abblix.DependencyInjection.UnitTests.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace Abblix.DependencyInjection.UnitTests;

public class ComposeTests
{
    [Fact]
    public void Compose_CoversAFamilyOfOne()
    {
        var services = new ServiceCollection();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceA>());

        services.Compose<IPrimaryService, PrimaryServiceComposite>();

        // Skipping a family of one would leave the caller believing in a composite that is not there, which
        // every later decision (a second composition, the cursor, the routing) would read differently.
        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPrimaryService>();

        Assert.IsType<PrimaryServiceComposite>(resolved);
        Assert.StartsWith(nameof(ServiceA), resolved.GetValue());
    }

    [Fact]
    public void Compose_LeavesAFamilyOfNoneAlone()
    {
        var services = new ServiceCollection();

        services.Compose<IPrimaryService, PrimaryServiceComposite>();

        // Nothing to compose, and registering a composite over nothing would make the service resolvable
        // where the host registered none.
        Assert.Empty(services);
    }

    [Fact]
    public void Compose_Once_WrapsAllLeavesInComposite()
    {
        var services = new ServiceCollection();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceA>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceB>());

        services.Compose<IPrimaryService, PrimaryServiceComposite>();

        using var provider = services.BuildServiceProvider();
        var resolved = provider.GetRequiredService<IPrimaryService>();

        Assert.IsType<PrimaryServiceComposite>(resolved);
        var value = resolved.GetValue();
        Assert.Contains("ServiceA", value);
        Assert.Contains("ServiceB", value);
    }

    // A second Compose of the same composite must throw at registration: its alias child would resolve back
    // to the composite under construction, a singleton that deadlocks on first resolve.
    [Fact]
    public void Compose_SecondTimeForSameComposite_ThrowsInsteadOfSelfReferentialComposite()
    {
        var services = new ServiceCollection();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceA>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceB>());
        services.Compose<IPrimaryService, PrimaryServiceComposite>();

        // Re-add the leaves exactly as an accidental second opt-in would: the first Compose physically removed
        // the originals, so TryAddEnumerable no longer dedupes them and they land beside the alias.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceA>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceB>());

        var ex = Assert.Throws<InvalidOperationException>(
            () => services.Compose<IPrimaryService, PrimaryServiceComposite>());

        Assert.Contains(nameof(IPrimaryService), ex.Message);
    }

    [Fact]
    public void Compose_SecondTimeForADifferentComposite_ThrowsToo()
    {
        var services = new ServiceCollection();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceA>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPrimaryService, ServiceB>());
        services.Compose<IPrimaryService, PrimaryServiceComposite>();

        // The guard asks whether this family is composed, not whether that composite type is registered: else
        // the first composite's alias becomes a member of the family it heads, and the resolve never returns.
        var ex = Assert.Throws<InvalidOperationException>(
            () => services.Compose<IPrimaryService, SecondPrimaryServiceComposite>());

        Assert.Contains(nameof(IPrimaryService), ex.Message);
    }
}
