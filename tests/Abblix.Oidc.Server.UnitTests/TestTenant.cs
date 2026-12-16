// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Moq;

namespace Abblix.Oidc.Server.UnitTests;

public static class TestTenant
{
    // Matched by id, as a tenant read through the server is a new definition on each read; another id gets nothing back
    public static TenantDefinition Matched => Match.Create<TenantDefinition>(
        tenant => string.Equals(tenant.Id, TestIssuer.TenantId, StringComparison.Ordinal));
}
