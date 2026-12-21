// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Conformance.TestHost;

public sealed record LoginServices(
    IAuthSessionService AuthService,
    IOidcEndpointResolver EndpointResolver,
    ISessionIdGenerator SessionIdGenerator,
    TimeProvider TimeProvider,
    IAuthorizationRequestStorage PendingRequests,
    IClientInfoProvider Clients,
    ConformanceUser ConformanceUser);
