// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

// Spelled out rather than left to ImplicitUsings, because this file is compiled into suites that do not enable it.
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.Tests.Shared;

// By default the server keeps error responses for an openly registered client; these test hosts want them sent.
public sealed class EveryRedirectUriTrusted : IRedirectUriTrustPolicy
{
    public static void Register(IServiceCollection services)
        => services.Replace(ServiceDescriptor.Singleton<IRedirectUriTrustPolicy, EveryRedirectUriTrusted>());

    public Task<bool> IsTrustedAsync(TenantDefinition tenant, ClientInfo client) => Task.FromResult(true);
}
