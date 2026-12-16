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
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DependencyInjection;

// Discovery and registration checks read IGrantTypeInformer, so every grant handler the token endpoint dispatches
// on has to appear there too
public class AddAuthorizationGrantTests
{
    // Mirrors the internal GetImplementationType: a factory's second generic argument is the implementation type
    private static System.Type? ImplementationTypeOf(ServiceDescriptor d)
    {
        if (d.ImplementationType != null) return d.ImplementationType;
        if (d.ImplementationInstance != null) return d.ImplementationInstance.GetType();
        if (d.ImplementationFactory != null)
        {
            var args = d.ImplementationFactory.GetType().GetGenericArguments();
            if (args.Length == 2) return args[1];
        }
        return null;
    }

    private sealed class StubGrantHandler : IAuthorizationGrantHandler
    {
        public IEnumerable<string> GrantTypesSupported { get; } = ["urn:test:stub"];

        public Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(TenantDefinition tenant, TokenRequest request, ClientInfo clientInfo, IClientInfoProvider clients, CancellationToken cancellationToken)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(
                new OidcError(ErrorCodes.UnsupportedGrantType, "stub"));
    }

    private sealed class OtherStubGrantHandler : IAuthorizationGrantHandler
    {
        public IEnumerable<string> GrantTypesSupported { get; } = ["urn:test:other"];

        public Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(TenantDefinition tenant, TokenRequest request, ClientInfo clientInfo, IClientInfoProvider clients, CancellationToken cancellationToken)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(
                new OidcError(ErrorCodes.UnsupportedGrantType, "other"));
    }

    [Fact]
    public void AddAuthorizationGrant_RegistersUnderBothServiceTypes()
    {
        var services = new ServiceCollection();

        services.AddAuthorizationGrant<StubGrantHandler>();

        var grantHandlerDescriptors = services
            .Where(d => d.ServiceType == typeof(IAuthorizationGrantHandler))
            .ToList();
        var informerDescriptors = services
            .Where(d => d.ServiceType == typeof(IGrantTypeInformer))
            .ToList();

        Assert.Single(grantHandlerDescriptors);
        Assert.Equal(typeof(StubGrantHandler), ImplementationTypeOf(grantHandlerDescriptors[0]));
        Assert.Single(informerDescriptors);
        Assert.Equal(typeof(StubGrantHandler), ImplementationTypeOf(informerDescriptors[0]));
    }

    [Fact]
    public void AddAuthorizationGrant_BothInterfaceResolutions_ReturnSameInstance()
    {
        var services = new ServiceCollection();
        services.AddAuthorizationGrant<StubGrantHandler>();
        var provider = services.BuildServiceProvider();

        var asGrantHandler = provider.GetRequiredService<IEnumerable<IAuthorizationGrantHandler>>()
            .OfType<StubGrantHandler>()
            .Single();
        var asInformer = provider.GetRequiredService<IEnumerable<IGrantTypeInformer>>()
            .OfType<StubGrantHandler>()
            .Single();
        var asConcrete = provider.GetRequiredService<StubGrantHandler>();

        Assert.Same(asConcrete, asGrantHandler);
        Assert.Same(asConcrete, asInformer);
    }

    [Fact]
    public void AddAuthorizationGrant_CalledTwiceWithSameImpl_RegisteredOnce()
    {
        var services = new ServiceCollection();

        services.AddAuthorizationGrant<StubGrantHandler>();
        services.AddAuthorizationGrant<StubGrantHandler>();

        Assert.Single(services, d =>
            d.ServiceType == typeof(IAuthorizationGrantHandler) &&
            ImplementationTypeOf(d) == typeof(StubGrantHandler));
        Assert.Single(services, d =>
            d.ServiceType == typeof(IGrantTypeInformer) &&
            ImplementationTypeOf(d) == typeof(StubGrantHandler));
    }

    [Fact]
    public void AddAuthorizationGrant_DifferentImpls_RegisteredIndependently()
    {
        var services = new ServiceCollection();

        services.AddAuthorizationGrant<StubGrantHandler>();
        services.AddAuthorizationGrant<OtherStubGrantHandler>();

        var grantHandlerImpls = services
            .Where(d => d.ServiceType == typeof(IAuthorizationGrantHandler))
            .Select(d => ImplementationTypeOf(d))
            .ToList();
        var informerImpls = services
            .Where(d => d.ServiceType == typeof(IGrantTypeInformer))
            .Select(d => ImplementationTypeOf(d))
            .ToList();

        Assert.Contains(typeof(StubGrantHandler), grantHandlerImpls);
        Assert.Contains(typeof(OtherStubGrantHandler), grantHandlerImpls);
        Assert.Contains(typeof(StubGrantHandler), informerImpls);
        Assert.Contains(typeof(OtherStubGrantHandler), informerImpls);
    }

    [Fact]
    public void AddAuthorizationCodeGrant_RegistersHandlerAsBothServiceTypes()
        => AssertDualRegistered<AuthorizationCodeGrantHandler>(s => s.AddAuthorizationCodeGrant());

    [Fact]
    public void AddRefreshTokenGrant_RegistersHandlerAsBothServiceTypes()
        => AssertDualRegistered<RefreshTokenGrantHandler>(s => s.AddRefreshTokenGrant());

    [Fact]
    public void AddClientCredentialsGrant_RegistersHandlerAsBothServiceTypes()
        => AssertDualRegistered<ClientCredentialsGrantHandler>(s => s.AddClientCredentialsGrant());

    private static void AssertDualRegistered<TImpl>(System.Action<IServiceCollection> register)
        where TImpl : class, IAuthorizationGrantHandler
    {
        var services = new ServiceCollection();
        register(services);

        Assert.Contains(services, d =>
            d.ServiceType == typeof(IAuthorizationGrantHandler) &&
            ImplementationTypeOf(d) == typeof(TImpl));
        Assert.Contains(services, d =>
            d.ServiceType == typeof(IGrantTypeInformer) &&
            ImplementationTypeOf(d) == typeof(TImpl));
    }

    [Fact]
    public void EnablePasswordGrant_RegistersPasswordGrantAsBothServiceTypes()
    {
        var services = new ServiceCollection();

        services.EnablePasswordGrant();

        Assert.Contains(services, d =>
            d.ServiceType == typeof(IAuthorizationGrantHandler) &&
            ImplementationTypeOf(d) == typeof(PasswordGrantHandler));
        Assert.Contains(services, d =>
            d.ServiceType == typeof(IGrantTypeInformer) &&
            ImplementationTypeOf(d) == typeof(PasswordGrantHandler));
    }

    // Compose removes the leaves from IAuthorizationGrantHandler only, so their informer registrations survive
    [Fact]
    public void AddOidcServices_RegistersBuiltInGrantHandlersAsGrantTypeInformer()
    {
        var services = new ServiceCollection();
        services.AddOidcServices(opts => opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer }));

        var informerImpls = services
            .Where(d => d.ServiceType == typeof(IGrantTypeInformer))
            .Select(d => ImplementationTypeOf(d))
            .ToList();

        Assert.Contains(typeof(AuthorizationCodeGrantHandler), informerImpls);
        Assert.Contains(typeof(RefreshTokenGrantHandler), informerImpls);
        Assert.Contains(typeof(ClientCredentialsGrantHandler), informerImpls);
        Assert.Contains(typeof(JwtBearerGrantHandler), informerImpls);
    }

    [Fact]
    public void AddOidcServices_WithoutPasswordOptIn_ExcludesPasswordGrantFromInformer()
    {
        var services = new ServiceCollection();
        services.AddOidcServices(opts => opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer }));

        var informerImpls = services
            .Where(d => d.ServiceType == typeof(IGrantTypeInformer))
            .Select(d => ImplementationTypeOf(d))
            .ToList();

        Assert.DoesNotContain(typeof(PasswordGrantHandler), informerImpls);
    }

    [Fact]
    public void AddOidcServices_WithPasswordOptIn_IncludesPasswordGrantInInformer()
    {
        var services = new ServiceCollection();
        services
            .EnablePasswordGrant()
            .AddOidcServices(opts => opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer }));

        var informerImpls = services
            .Where(d => d.ServiceType == typeof(IGrantTypeInformer))
            .Select(d => ImplementationTypeOf(d))
            .ToList();

        Assert.Contains(typeof(PasswordGrantHandler), informerImpls);
    }

    // Registered after AddOidcCore, the handler would land beside the composite and never be dispatched to
    [Fact]
    public void AddAuthorizationGrant_AfterOidcCore_ThrowsWithOrderingGuidance()
    {
        var services = new ServiceCollection();
        services.AddOidcServices(opts => opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer }));

        var exception = Assert.Throws<InvalidOperationException>(
            () => services.AddAuthorizationGrant<StubGrantHandler>());

        Assert.Contains(nameof(StubGrantHandler), exception.Message);
        Assert.Contains("AddOidcCore", exception.Message);
    }

    [Fact]
    public void AddAuthorizationGrant_BeforeOidcCore_IsAccepted()
    {
        var services = new ServiceCollection();
        services.AddAuthorizationGrant<StubGrantHandler>();

        var exception = Record.Exception(
            () => services.AddOidcServices(opts => opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer })));

        Assert.Null(exception);
    }

    [Fact]
    public void EnablePasswordGrant_AfterOidcCore_IsRejectedByTheOrderingGuard()
    {
        var services = new ServiceCollection();
        services.AddOidcServices(opts => opts.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer }));

        var exception = Assert.Throws<InvalidOperationException>(() => services.EnablePasswordGrant());

        Assert.Contains(nameof(PasswordGrantHandler), exception.Message);
        Assert.Contains("AddOidcCore", exception.Message);
    }
}
