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
using System.Threading.Tasks;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests;

/// <summary>
/// A service with several public constructors names the one a container builds it through, so it is created with a
/// dependency of the host's own as well.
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

    [Theory]
    [InlineData(typeof(RefreshTokenService))]
    [InlineData(typeof(RevocationRequestProcessor))]
    public async Task A_service_is_created_with_a_dependency_of_the_hosts_own(Type service)
    {
        await using var provider = BuildHost();
        await using var scope = provider.CreateAsyncScope();

        var created = scope.ServiceProvider.CreateService(
            service, Dependency.Override<TimeProvider>(new FakeTimeProvider()));

        Assert.IsType(service, created);
    }

    private static ServiceProvider BuildHost()
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserInfoProvider>());
        services.AddSingleton(Mock.Of<IParameterValidator>());
        services.AddSingleton(Mock.Of<IRequestInfoProvider>());
        services.AddSingleton(Mock.Of<IAuthSessionService>());
        services.AddHttpContextAccessor();
        services.AddOidcCore(options =>
        {
            options.Issuer = TestConstants.DefaultIssuer.OriginalString;
            options.SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)];
        });
        return services.BuildServiceProvider();
    }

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
