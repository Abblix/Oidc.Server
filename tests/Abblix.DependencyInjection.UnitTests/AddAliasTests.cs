// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using Abblix.DependencyInjection.UnitTests.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.DependencyInjection.UnitTests;

public class AddAliasTests
{
	[Fact]
	public void AddAlias_WhenMultipleServicesAliasedToMultipleInterfaces_ReturnsMatchingInstances()
	{
		var services = new ServiceCollection();

		services.AddScoped<ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();
		services.AddAlias<IAliasService, ServiceA>();

		services.AddScoped<ServiceB>();
		services.AddAlias<IPrimaryService, ServiceB>();
		services.AddAlias<IAliasService, ServiceB>();

		var serviceProvider = services.BuildServiceProvider();

		var primaryServices = serviceProvider.GetServices<IPrimaryService>().ToArray();
		var baseServices = serviceProvider.GetServices<IAliasService>().ToArray();

		Assert.Equal(2, primaryServices.Length);
		Assert.Equal(2, baseServices.Length);

		Assert.Same(primaryServices[0], baseServices[0]);
		Assert.Same(primaryServices[1], baseServices[1]);

		Assert.IsType<ServiceA>(primaryServices[0]);
		Assert.IsType<ServiceB>(primaryServices[1]);

		Assert.IsType<ServiceA>(baseServices[0]);
		Assert.IsType<ServiceB>(baseServices[1]);
	}

	[Fact]
	public void AddAlias_WhenResolvingIndividually_ReturnsSameInstance()
	{
		var services = new ServiceCollection();
		services.AddSingleton<ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();
		services.AddAlias<IBaseService, ServiceA>();

		var serviceProvider = services.BuildServiceProvider();

		var primaryService = serviceProvider.GetRequiredService<IPrimaryService>();
		var baseService = serviceProvider.GetRequiredService<IBaseService>();

		Assert.Same(primaryService, baseService);
	}

	[Fact]
	public void AddAlias_WhenResolvingAsIEnumerable_ReturnsFromAllAliases()
	{
		var services = new ServiceCollection();

		services.AddSingleton<ServiceA>();
		services.AddAlias<IAliasService, ServiceA>();

		services.AddSingleton<ServiceB>();
		services.AddAlias<IAliasService, ServiceB>();

		var serviceProvider = services.BuildServiceProvider();

		var aliasServices = serviceProvider.GetRequiredService<IEnumerable<IAliasService>>().ToArray();

		Assert.Equal(2, aliasServices.Length);
		Assert.NotNull(aliasServices[0]);
		Assert.NotNull(aliasServices[1]);
		Assert.NotSame(aliasServices[0], aliasServices[1]);
	}

	[Theory]
	[InlineData(ServiceLifetime.Transient)]
	[InlineData(ServiceLifetime.Scoped)]
	[InlineData(ServiceLifetime.Singleton)]
	public void AddAlias_PreservesOriginalLifetime(ServiceLifetime lifetime)
	{
		var services = new ServiceCollection();

		switch (lifetime)
		{
			case ServiceLifetime.Transient:
				services.AddTransient<ServiceA>();
				break;
			case ServiceLifetime.Scoped:
				services.AddScoped<ServiceA>();
				break;
			case ServiceLifetime.Singleton:
				services.AddSingleton<ServiceA>();
				break;
		}

		services.AddAlias<IAliasService, ServiceA>();

		var aliasDescriptor = services.Last(d => d.ServiceType == typeof(IAliasService));

		Assert.Equal(lifetime, aliasDescriptor.Lifetime);
	}

	[Fact]
	public void AddAlias_WhenSourceNotRegistered_ThrowsException()
	{
		var services = new ServiceCollection();

		var exception = Assert.Throws<InvalidOperationException>(
			() => services.AddAlias<IAliasService, ServiceA>());

		Assert.Contains("No registration found", exception.Message);
		Assert.Contains(nameof(ServiceA), exception.Message);
	}

	[Fact]
	public void AddAlias_WithSingleton_ReturnsSameInstanceAcrossScopes()
	{
		var services = new ServiceCollection();
		services.AddSingleton<ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();
		services.AddAlias<IAliasService, ServiceA>();

		var serviceProvider = services.BuildServiceProvider();

		IPrimaryService primaryService1;
		IAliasService aliasService1;
		using (var scope1 = serviceProvider.CreateScope())
		{
			primaryService1 = scope1.ServiceProvider.GetRequiredService<IPrimaryService>();
			aliasService1 = scope1.ServiceProvider.GetRequiredService<IAliasService>();
		}

		IPrimaryService primaryService2;
		IAliasService aliasService2;
		using (var scope2 = serviceProvider.CreateScope())
		{
			primaryService2 = scope2.ServiceProvider.GetRequiredService<IPrimaryService>();
			aliasService2 = scope2.ServiceProvider.GetRequiredService<IAliasService>();
		}

		Assert.Same(primaryService1, primaryService2);
		Assert.Same(aliasService1, aliasService2);
		Assert.Same(primaryService1, aliasService1);
	}

	[Fact]
	public void AddAlias_WithScoped_ReturnsSameInstanceWithinScope()
	{
		var services = new ServiceCollection();
		services.AddScoped<ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();
		services.AddAlias<IAliasService, ServiceA>();

		var serviceProvider = services.BuildServiceProvider();

		using (var scope1 = serviceProvider.CreateScope())
		{
			var primaryService = scope1.ServiceProvider.GetRequiredService<IPrimaryService>();
			var aliasService = scope1.ServiceProvider.GetRequiredService<IAliasService>();

			Assert.Same(primaryService, aliasService);
		}

		IPrimaryService instance1;
		using (var scope2 = serviceProvider.CreateScope())
		{
			instance1 = scope2.ServiceProvider.GetRequiredService<IPrimaryService>();
		}

		IPrimaryService instance2;
		using (var scope3 = serviceProvider.CreateScope())
		{
			instance2 = scope3.ServiceProvider.GetRequiredService<IPrimaryService>();
		}

		Assert.NotSame(instance1, instance2);
	}

	[Fact]
	public void AddAlias_WithTransient_ReturnsDifferentInstances()
	{
		var services = new ServiceCollection();
		services.AddTransient<ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();
		services.AddAlias<IAliasService, ServiceA>();

		var serviceProvider = services.BuildServiceProvider();

		var primaryService1 = serviceProvider.GetRequiredService<IPrimaryService>();
		var primaryService2 = serviceProvider.GetRequiredService<IPrimaryService>();
		var aliasService1 = serviceProvider.GetRequiredService<IAliasService>();
		var aliasService2 = serviceProvider.GetRequiredService<IAliasService>();

		Assert.NotSame(primaryService1, primaryService2);
		Assert.NotSame(aliasService1, aliasService2);
		Assert.NotSame(primaryService1, aliasService1);
	}

	[Fact]
	public void AddAlias_AfterAddSingletonByInterface_FindsSourceViaFactoryGenericArg()
	{
		var services = new ServiceCollection();
		services.AddSingleton<IBaseService, ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();

		var provider = services.BuildServiceProvider();

		var asBase = provider.GetRequiredService<IBaseService>();
		var asPrimary = provider.GetRequiredService<IPrimaryService>();

		Assert.IsType<ServiceA>(asBase);
		Assert.IsType<ServiceA>(asPrimary);
	}

	[Fact]
	public void AddAlias_AfterAddScopedByInterface_PreservesScopedSemantics()
	{
		var services = new ServiceCollection();
		services.AddScoped<IBaseService, ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();

		var provider = services.BuildServiceProvider();

		using var scope = provider.CreateScope();
		var asBase = scope.ServiceProvider.GetRequiredService<IBaseService>();
		var asPrimary = scope.ServiceProvider.GetRequiredService<IPrimaryService>();

		Assert.Same(asBase, asPrimary);
	}

	// The second alias must resolve through the concrete registration, not the first alias: capturing that
	// interface, its factory breaks under any later Compose-style replacement of it.
	[Fact]
	public void AddAlias_PreferConcreteSource_OverPreviousAlias()
	{
		var services = new ServiceCollection();
		services.AddSingleton<ServiceA>();
		services.AddAlias<IPrimaryService, ServiceA>();
		services.AddAlias<IAliasService, ServiceA>();

		var provider = services.BuildServiceProvider();

		var asPrimary = provider.GetRequiredService<IPrimaryService>();
		var asAlias = provider.GetRequiredService<IAliasService>();
		var concrete = provider.GetRequiredService<ServiceA>();

		Assert.Same(concrete, asPrimary);
		Assert.Same(concrete, asAlias);
	}
}
