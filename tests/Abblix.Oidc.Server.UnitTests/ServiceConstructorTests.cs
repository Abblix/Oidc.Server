// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests;

/// <summary>
/// A service with several public constructors names the one <see cref="ActivatorUtilities"/> creates it through, so it
/// is created with a dependency of the host's own as well.
/// </summary>
public class ServiceConstructorTests
{
    private static readonly Assembly[] ServerAssemblies =
    [
        typeof(RefreshTokenService).Assembly,
        typeof(global::Abblix.Oidc.Server.Mvc.ServiceCollectionExtensions).Assembly,
        typeof(global::Abblix.Oidc.Server.MinimalApi.ServiceCollectionExtensions).Assembly,
        typeof(global::Abblix.Oidc.Server.AspNetCore.CorsServiceCollectionExtensions).Assembly,
    ];

    [Fact]
    public void Every_service_with_several_public_constructors_marks_one()
    {
        var unmarked = Services()
            .Where(type => type.GetConstructors().Count(IsMarked) != 1)
            .Select(type => type.FullName);

        Assert.Empty(unmarked);
    }

    /// <summary>
    /// The method registering a service leaves nothing to add for a host that has the service's dependencies and creates
    /// it with one of its own.
    /// </summary>
    [Fact]
    public void The_refresh_token_service_is_created_with_a_dependency_of_the_hosts_own()
        => AssertCreated<RefreshTokenService, TimeProvider>(services => services.AddRefreshToken());

    /// <inheritdoc cref="The_refresh_token_service_is_created_with_a_dependency_of_the_hosts_own"/>
    [Fact]
    public void The_revocation_processor_is_created_with_a_dependency_of_the_hosts_own()
        => AssertCreated<RevocationRequestProcessor, TimeProvider>(services => services.AddRevocationEndpoint());

    /// <inheritdoc cref="The_refresh_token_service_is_created_with_a_dependency_of_the_hosts_own"/>
    [Fact]
    public void The_code_reuse_decorator_is_created_with_a_dependency_of_the_hosts_own()
        => AssertCreated<AuthorizationCodeReusePreventingDecorator, ITokenRequestProcessor>(
            services => services.AddTokenEndpoint());

    private static void AssertCreated<TService, TOwn>(Action<IServiceCollection> register) where TOwn : class
    {
        var services = new ServiceCollection();
        register(services);

        var dependencies = typeof(TService).GetConstructors().MinBy(constructor => constructor.GetParameters().Length)!
            .GetParameters();
        foreach (var dependency in dependencies)
            services.AddSingleton(dependency.ParameterType, MockOf(dependency.ParameterType));

        using var provider = services.BuildServiceProvider();
        Assert.IsType<TService>(provider.CreateService<TService>(Dependency.Override(Mock.Of<TOwn>())));
    }

    private static object MockOf(Type type) => ((Mock)Activator.CreateInstance(typeof(Mock<>).MakeGenericType(type))!).Object;

    // The walk is known to find services
    [Fact]
    public void The_walk_finds_the_services()
        => Assert.Contains(typeof(RefreshTokenService), Services());

    /// <summary>
    /// The public classes with several public constructors one of which takes a service, told by its being an
    /// interface other than a collection. A record carries data.
    /// </summary>
    private static IEnumerable<Type> Services()
        => from assembly in ServerAssemblies
           from type in assembly.GetExportedTypes()
           where type is { IsClass: true, IsAbstract: false } && type.GetMethod("<Clone>$") is null
           let constructors = type.GetConstructors()
           where constructors.Length > 1 &&
                 constructors.SelectMany(constructor => constructor.GetParameters()).Any(TakesService)
           select type;

    private static bool TakesService(ParameterInfo parameter)
        => parameter.ParameterType is { IsInterface: true } type && !typeof(IEnumerable).IsAssignableFrom(type);

    private static bool IsMarked(ConstructorInfo constructor)
        => constructor.IsDefined(typeof(ActivatorUtilitiesConstructorAttribute));
}
