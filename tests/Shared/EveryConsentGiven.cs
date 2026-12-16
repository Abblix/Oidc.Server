// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System.Threading.Tasks;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.Tests.Shared;

// With open registration the server does not start with AddConsentGrantedForEveryClient()'s provider, so a
// test host answers consent through a provider of its own.
public sealed class EveryConsentGiven : IUserConsentsProvider
{
    private readonly NullConsentService _granted = new();

    public static void Register(IServiceCollection services)
        => services.Replace(ServiceDescriptor.Singleton<IUserConsentsProvider, EveryConsentGiven>());

    public Task<UserConsents> GetUserConsentsAsync(
        TenantDefinition tenant, ValidAuthorizationRequest request, AuthSession authSession)
        => _granted.GetUserConsentsAsync(tenant, request, authSession);
}
