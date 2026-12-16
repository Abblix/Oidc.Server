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

public class AddKeyedAliasTests
{
	private const string TestKey = "test-key";

	[Fact]
	public void AddKeyedAlias_WhenResolvingWithSameKey_ReturnsSameInstance()
	{
		var services = new ServiceCollection();
		const string key = TestKey;

		services.AddKeyedSingleton<ServiceA>(key);
		services.AddKeyedAlias<IPrimaryService, ServiceA>(key, key);
		services.AddKeyedAlias<IAliasService, ServiceA>(key, key);

		var serviceProvider = services.BuildServiceProvider();

		var service = serviceProvider.GetRequiredKeyedService<ServiceA>(key);
		var primaryService = serviceProvider.GetRequiredKeyedService<IPrimaryService>(key);
		var aliasService = serviceProvider.GetRequiredKeyedService<IAliasService>(key);

		Assert.Same(service, primaryService);
		Assert.Same(service, aliasService);
		Assert.Same(primaryService, aliasService);
	}

	[Fact]
	public void AddKeyedAlias_FromNonKeyedToKeyed_ReturnsCorrectInstance()
	{
		var services = new ServiceCollection();
		const string key = "my-key";

		services.AddSingleton<ServiceA>();
		services.AddKeyedAlias<IPrimaryService, ServiceA>(key, sourceKey: null);

		var serviceProvider = services.BuildServiceProvider();

		var service = serviceProvider.GetRequiredService<ServiceA>();
		var primaryService = serviceProvider.GetRequiredKeyedService<IPrimaryService>(key);

		Assert.Same(service, primaryService);
	}

	[Fact]
	public void AddKeyedAlias_WithTransientLifetime_ReturnsDifferentInstances()
	{
		var services = new ServiceCollection();
		const string key1 = "key1";
		const string key2 = "key2";

		services.AddKeyedTransient<ServiceA>(key1);
		services.AddKeyedAlias<IPrimaryService, ServiceA>(key1, key1);

		services.AddKeyedTransient<ServiceA>(key2);
		services.AddKeyedAlias<IPrimaryService, ServiceA>(key2, key2);

		var serviceProvider = services.BuildServiceProvider();

		var service1 = serviceProvider.GetRequiredKeyedService<IPrimaryService>(key1);
		var service2 = serviceProvider.GetRequiredKeyedService<IPrimaryService>(key2);

		Assert.NotSame(service1, service2);
	}

	[Fact]
	public void TryAddKeyedAlias_WhenAliasKeyAlreadyRegistered_PreregistrationWins()
	{
		var services = new ServiceCollection();
		const string key = TestKey;
		var preregistered = new ServiceA();

		services.AddKeyedSingleton<IPrimaryService>(key, preregistered);
		services.AddKeyedSingleton<ServiceA>(key);

		services.TryAddKeyedAlias<IPrimaryService, ServiceA>(key, key);

		Assert.Single(services, d => d.ServiceType == typeof(IPrimaryService) && Equals(d.ServiceKey, key));

		var serviceProvider = services.BuildServiceProvider();
		Assert.Same(preregistered, serviceProvider.GetRequiredKeyedService<IPrimaryService>(key));
	}

	[Fact]
	public void TryAddKeyedAlias_WhenAbsent_RegistersAlias()
	{
		var services = new ServiceCollection();
		const string key = TestKey;

		services.AddKeyedSingleton<ServiceA>(key);

		services.TryAddKeyedAlias<IPrimaryService, ServiceA>(key, key);

		var serviceProvider = services.BuildServiceProvider();

		Assert.Same(
			serviceProvider.GetRequiredKeyedService<ServiceA>(key),
			serviceProvider.GetRequiredKeyedService<IPrimaryService>(key));
	}

	[Fact]
	public void TryAddKeyedAlias_DifferentKey_StillAdds()
	{
		var services = new ServiceCollection();
		const string key1 = "key1";
		const string key2 = "key2";

		services.AddKeyedSingleton<ServiceA>(key1);
		services.AddKeyedSingleton<ServiceA>(key2);
		services.TryAddKeyedAlias<IPrimaryService, ServiceA>(key1, key1);

		services.TryAddKeyedAlias<IPrimaryService, ServiceA>(key2, key2);

		var serviceProvider = services.BuildServiceProvider();

		Assert.Same(
			serviceProvider.GetRequiredKeyedService<ServiceA>(key1),
			serviceProvider.GetRequiredKeyedService<IPrimaryService>(key1));
		Assert.Same(
			serviceProvider.GetRequiredKeyedService<ServiceA>(key2),
			serviceProvider.GetRequiredKeyedService<IPrimaryService>(key2));
	}

	[Theory]
	[InlineData(ServiceLifetime.Transient)]
	[InlineData(ServiceLifetime.Scoped)]
	[InlineData(ServiceLifetime.Singleton)]
	public void AddKeyedAlias_PreservesOriginalLifetime(ServiceLifetime lifetime)
	{
		var services = new ServiceCollection();
		const string key = TestKey;

		switch (lifetime)
		{
			case ServiceLifetime.Transient:
				services.AddKeyedTransient<ServiceA>(key);
				break;
			case ServiceLifetime.Scoped:
				services.AddKeyedScoped<ServiceA>(key);
				break;
			case ServiceLifetime.Singleton:
				services.AddKeyedSingleton<ServiceA>(key);
				break;
		}

		services.AddKeyedAlias<IAliasService, ServiceA>(key, key);

		var aliasDescriptor = services.Last(d => d.ServiceType == typeof(IAliasService) && Equals(d.ServiceKey, key));

		Assert.Equal(lifetime, aliasDescriptor.Lifetime);
	}

	[Fact]
	public void AddKeyedAlias_WhenSourceNotRegistered_ThrowsException()
	{
		var services = new ServiceCollection();
		const string key = "missing-key";

		var exception = Assert.Throws<InvalidOperationException>(
			() => services.AddKeyedAlias<IAliasService, ServiceA>(key, key));

		Assert.Contains("No registration found", exception.Message);
		Assert.Contains(nameof(ServiceA), exception.Message);
	}

	[Fact]
	public void AddKeyedAlias_WithScoped_ReturnsSameInstanceWithinScope()
	{
		var services = new ServiceCollection();
		const string key = "scoped-key";

		services.AddKeyedScoped<ServiceA>(key);
		services.AddKeyedAlias<IPrimaryService, ServiceA>(key, key);
		services.AddKeyedAlias<IAliasService, ServiceA>(key, key);

		var serviceProvider = services.BuildServiceProvider();

		using (var scope1 = serviceProvider.CreateScope())
		{
			var primaryService = scope1.ServiceProvider.GetRequiredKeyedService<IPrimaryService>(key);
			var aliasService = scope1.ServiceProvider.GetRequiredKeyedService<IAliasService>(key);

			Assert.Same(primaryService, aliasService);
		}

		IPrimaryService instance1;
		using (var scope2 = serviceProvider.CreateScope())
		{
			instance1 = scope2.ServiceProvider.GetRequiredKeyedService<IPrimaryService>(key);
		}

		IPrimaryService instance2;
		using (var scope3 = serviceProvider.CreateScope())
		{
			instance2 = scope3.ServiceProvider.GetRequiredKeyedService<IPrimaryService>(key);
		}

		Assert.NotSame(instance1, instance2);
	}

	[Fact]
	public void AddKeyedAlias_MultipleKeysWithSameType_ReturnsAllInstances()
	{
		var services = new ServiceCollection();
		const string key1 = "primary";
		const string key2 = "secondary";

		services.AddKeyedSingleton<ServiceA>(key1);
		services.AddKeyedAlias<IPrimaryService, ServiceA>(key1, key1);

		services.AddKeyedSingleton<ServiceB>(key2);
		services.AddKeyedAlias<IPrimaryService, ServiceB>(key2, key2);

		var serviceProvider = services.BuildServiceProvider();

		var service1 = serviceProvider.GetRequiredKeyedService<IPrimaryService>(key1);
		var service2 = serviceProvider.GetRequiredKeyedService<IPrimaryService>(key2);

		Assert.IsType<ServiceA>(service1);
		Assert.IsType<ServiceB>(service2);
		Assert.NotSame(service1, service2);
	}
}
