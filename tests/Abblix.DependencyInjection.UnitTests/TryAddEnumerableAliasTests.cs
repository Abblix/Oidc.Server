// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System;
using System.Linq;
using Abblix.DependencyInjection.UnitTests.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.DependencyInjection.UnitTests;

public class TryAddEnumerableAliasTests
{
    [Fact]
    public void TryAddEnumerableAlias_SharesInstanceBetweenSourceAndAlias()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();

        var concrete = provider.GetRequiredService<ServiceA>();
        var aliased = provider.GetServices<IPrimaryService>().Single();

        Assert.Same(concrete, aliased);
    }

    [Fact]
    public void TryAddEnumerableAlias_SameSource_TwoAliases_AllResolveToSameInstance()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IAliasService, ServiceA>();

        var provider = services.BuildServiceProvider();

        var concrete = provider.GetRequiredService<ServiceA>();
        var asPrimary = provider.GetServices<IPrimaryService>().Single();
        var asAlias = provider.GetServices<IAliasService>().Single();

        Assert.Same(concrete, asPrimary);
        Assert.Same(concrete, asAlias);
    }

    [Fact]
    public void TryAddEnumerableAlias_TwoDistinctImpls_PopulatesEnumerableWithBoth()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.AddSingleton<ServiceB>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceB>();

        var provider = services.BuildServiceProvider();
        var primaries = provider.GetServices<IPrimaryService>().ToArray();

        Assert.Equal(2, primaries.Length);
        Assert.IsType<ServiceA>(primaries[0]);
        Assert.IsType<ServiceB>(primaries[1]);
    }

    [Fact]
    public void TryAddEnumerableAlias_CalledTwiceForSameImpl_RegisteredOnce()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();

        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();
        var primaries = provider.GetServices<IPrimaryService>().ToArray();

        Assert.Single(primaries);
    }

    // The helper's factory must stay typed as Func<IServiceProvider, TImpl>: an object-typed one gives
    // TryAddEnumerable typeof(object) as the implementation type, and it throws instead of deduplicating.
    [Fact]
    public void TryAddEnumerableAlias_TwoCalls_AddSingleDescriptorEntry()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();

        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var primaryDescriptors = services
            .Where(d => d.ServiceType == typeof(IPrimaryService))
            .ToArray();

        Assert.Single(primaryDescriptors);
    }

    [Fact]
    public void TryAddEnumerableAlias_TwoImplsEachCalledTwice_TwoDistinctDescriptors()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();
        services.AddSingleton<ServiceB>();

        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceB>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceB>();

        var primaryDescriptors = services
            .Where(d => d.ServiceType == typeof(IPrimaryService))
            .ToArray();

        Assert.Equal(2, primaryDescriptors.Length);

        var provider = services.BuildServiceProvider();
        var primaries = provider.GetServices<IPrimaryService>().ToArray();
        Assert.Equal(2, primaries.Length);
        Assert.IsType<ServiceA>(primaries[0]);
        Assert.IsType<ServiceB>(primaries[1]);
    }

    // Each call captures its own closure; TryAddEnumerable compares implementation types, not delegates.
    [Fact]
    public void TryAddEnumerableAlias_DistinctClosuresPerCall_StillDedupedByImplType()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();

        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var primaryDescriptors = services
            .Where(d => d.ServiceType == typeof(IPrimaryService))
            .ToArray();

        Assert.Single(primaryDescriptors);
    }

    [Fact]
    public void TryAddEnumerableAlias_SingletonSource_SameInstanceAcrossScopes()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();
        using var scope1 = provider.CreateScope();
        using var scope2 = provider.CreateScope();

        var s1 = scope1.ServiceProvider.GetServices<IPrimaryService>().Single();
        var s2 = scope2.ServiceProvider.GetServices<IPrimaryService>().Single();

        Assert.Same(s1, s2);
    }

    [Fact]
    public void TryAddEnumerableAlias_ScopedSource_SameInstanceWithinScope_DifferentAcrossScopes()
    {
        var services = new ServiceCollection();
        services.AddScoped<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();
        using var scope1 = provider.CreateScope();
        using var scope2 = provider.CreateScope();

        var s1a = scope1.ServiceProvider.GetServices<IPrimaryService>().Single();
        var s1b = scope1.ServiceProvider.GetRequiredService<ServiceA>();
        var s2 = scope2.ServiceProvider.GetServices<IPrimaryService>().Single();

        Assert.Same(s1a, s1b);
        Assert.NotSame(s1a, s2);
    }

    [Fact]
    public void TryAddEnumerableAlias_TransientSource_FreshInstancePerResolution()
    {
        var services = new ServiceCollection();
        services.AddTransient<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();

        var first = provider.GetServices<IPrimaryService>().Single();
        var second = provider.GetServices<IPrimaryService>().Single();

        Assert.IsType<ServiceA>(first);
        Assert.IsType<ServiceA>(second);
        Assert.NotSame(first, second);
    }

    [Fact]
    public void TryAddEnumerableAlias_NoSourceRegistration_Throws()
    {
        var services = new ServiceCollection();

        var ex = Assert.Throws<InvalidOperationException>(
            () => services.TryAddEnumerableAlias<IPrimaryService, ServiceA>());

        Assert.Contains(nameof(ServiceA), ex.Message);
    }

    [Fact]
    public void TryAddEnumerableAlias_FindsSourceByImplementationType_NotJustServiceType()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IBaseService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();

        var asBase = provider.GetRequiredService<IBaseService>();
        var asPrimary = provider.GetServices<IPrimaryService>().Single();

        Assert.Same(asBase, asPrimary);
    }

    [Fact]
    public void TryAddEnumerableAlias_PreservesSourceLifetime_NotHardcodedSingleton()
    {
        var services = new ServiceCollection();
        services.AddScoped<ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var aliasDescriptor = services.Single(d =>
            d.ServiceType == typeof(IPrimaryService) &&
            d.GetImplementationTypeOrDefault() == typeof(ServiceA));

        Assert.Equal(ServiceLifetime.Scoped, aliasDescriptor.Lifetime);
    }

    [Fact]
    public void TryAddEnumerableAlias_ComposesWithAddAlias_AllShareSameInstance()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();
        services.AddAlias<IBaseService, ServiceA>();
        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();

        var provider = services.BuildServiceProvider();

        var concrete = provider.GetRequiredService<ServiceA>();
        var asBase = provider.GetRequiredService<IBaseService>();
        var asPrimary = provider.GetServices<IPrimaryService>().Single();

        Assert.Same(concrete, asBase);
        Assert.Same(concrete, asPrimary);
    }

    [Fact]
    public void TryAddEnumerableAlias_PreferConcreteSource_OverPreviousAlias()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ServiceA>();

        services.TryAddEnumerableAlias<IPrimaryService, ServiceA>();
        // This lookup must pick the concrete ServiceA registration, not the IPrimaryService alias just added,
        // whose factory also reports ServiceA as its implementation type.
        services.TryAddEnumerableAlias<IAliasService, ServiceA>();

        // Stands in for Compose<> on IPrimaryService: had the second alias captured that interface, it would
        // now cast the stand-in to ServiceA and throw InvalidCastException.
        var primaryDescriptors = services.Where(d => d.ServiceType == typeof(IPrimaryService)).ToArray();
        foreach (var d in primaryDescriptors)
            services.Remove(d);
        services.AddSingleton<IPrimaryService>(_ => new CompositeStandIn());

        var provider = services.BuildServiceProvider();

        var asAlias = provider.GetServices<IAliasService>().Single();
        Assert.IsType<ServiceA>(asAlias);
    }

    private sealed class CompositeStandIn : IPrimaryService
    {
        public string GetValue() => "composite";
    }
}