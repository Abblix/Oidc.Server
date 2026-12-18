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

public class DecorateKeyedTests
{
	private const string TestKey = "TestKey";

	[Fact]
	public void DecorateKeyed_WhenKeyedServiceExists_DecoratesIt()
	{
		var services = new ServiceCollection();
		services.AddKeyedScoped<IBaseService, ServiceA>(TestKey);

		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);
		var serviceProvider = services.BuildServiceProvider();

		var service = serviceProvider.GetRequiredKeyedService<IBaseService>(TestKey);
		Assert.IsType<ServiceDecorator>(service);
		var decorator = (ServiceDecorator)service;
		Assert.IsType<ServiceA>(decorator.Inner);
		Assert.StartsWith("Decorated:ServiceA", service.GetValue());
	}

	[Fact]
	public void DecorateKeyed_WhenKeyedServiceNotFound_FallsBackToNonKeyed()
	{
		var services = new ServiceCollection();
		services.AddScoped<IBaseService, ServiceA>();

		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);
		var serviceProvider = services.BuildServiceProvider();

		var keyedService = serviceProvider.GetRequiredKeyedService<IBaseService>(TestKey);
		Assert.IsType<ServiceDecorator>(keyedService);
		var decorator = (ServiceDecorator)keyedService;
		Assert.IsType<ServiceA>(decorator.Inner);

		var nonKeyedService = serviceProvider.GetRequiredService<IBaseService>();
		Assert.IsType<ServiceA>(nonKeyedService);
	}

	[Theory]
	[InlineData(ServiceLifetime.Transient)]
	[InlineData(ServiceLifetime.Scoped)]
	[InlineData(ServiceLifetime.Singleton)]
	public void DecorateKeyed_PreservesOriginalLifetime(ServiceLifetime lifetime)
	{
		var services = new ServiceCollection();

		switch (lifetime)
		{
			case ServiceLifetime.Transient:
				services.AddTransient<IBaseService, ServiceA>();
				break;
			case ServiceLifetime.Scoped:
				services.AddScoped<IBaseService, ServiceA>();
				break;
			case ServiceLifetime.Singleton:
				services.AddSingleton<IBaseService, ServiceA>();
				break;
		}

		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);

		var descriptor = services.Last(d =>
			d.ServiceType == typeof(IBaseService) &&
			Equals(d.ServiceKey, TestKey));
		Assert.Equal(lifetime, descriptor.Lifetime);
	}

	[Fact]
	public void DecorateKeyed_WhenNoServiceFound_ThrowsException()
	{
		var services = new ServiceCollection();

		var exception = Assert.Throws<InvalidOperationException>(
			() => services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey));
		Assert.Contains("No service of type", exception.Message);
		Assert.Contains(nameof(IBaseService), exception.Message);
	}

	[Fact]
	public void DecorateKeyed_WhenBothKeyedAndNonKeyedExist_PrefersKeyed()
	{
		var services = new ServiceCollection();
		services.AddScoped<IBaseService, ServiceA>();
		services.AddKeyedScoped<IBaseService, ServiceB>(TestKey);

		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);
		var serviceProvider = services.BuildServiceProvider();

		var keyedService = serviceProvider.GetRequiredKeyedService<IBaseService>(TestKey);
		Assert.IsType<ServiceDecorator>(keyedService);
		var decorator = (ServiceDecorator)keyedService;
		Assert.IsType<ServiceB>(decorator.Inner);

		var nonKeyedService = serviceProvider.GetRequiredService<IBaseService>();
		Assert.IsType<ServiceA>(nonKeyedService);
	}

	// The container resolves the last registration, so that is the one the keyed copy wraps.
	[Fact]
	public void DecorateKeyed_WhenSeveralNonKeyedExist_WrapsTheLastRegistered()
	{
		var services = new ServiceCollection();
		services.AddScoped<IBaseService, ServiceA>();
		services.AddScoped<IBaseService, ServiceB>();

		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);
		using var serviceProvider = services.BuildServiceProvider();

		var decorator = Assert.IsType<ServiceDecorator>(serviceProvider.GetRequiredKeyedService<IBaseService>(TestKey));
		Assert.IsType<ServiceB>(decorator.Inner);
	}

	[Fact]
	public void DecorateKeyed_DecoratorWrapsInnerService_PassesCallsThrough()
	{
		var services = new ServiceCollection();
		services.AddScoped<IBaseService, ServiceA>();
		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);
		var serviceProvider = services.BuildServiceProvider();

		var service = serviceProvider.GetRequiredKeyedService<IBaseService>(TestKey);

		Assert.StartsWith("Decorated:ServiceA", service.GetValue());
	}

	[Fact]
	public void DecorateKeyed_WithScopedLifetime_SameInstanceWithinScope()
	{
		var services = new ServiceCollection();
		services.AddScoped<IBaseService, ServiceA>();
		services.DecorateKeyed<IBaseService, ServiceDecorator>(TestKey);
		var serviceProvider = services.BuildServiceProvider();

		using var scope = serviceProvider.CreateScope();
		var service1 = scope.ServiceProvider.GetRequiredKeyedService<IBaseService>(TestKey);
		var service2 = scope.ServiceProvider.GetRequiredKeyedService<IBaseService>(TestKey);
		Assert.Same(service1, service2);
	}
}
