// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Model;

/// <summary>
/// A null member of a request read from JSON, as a request object is, states no value.
/// </summary>
public class RequestNullMembersTests
{
    private const string NullScope = """{ "scope": null }""";

    [Fact]
    public void AuthorizationRequest_NullScope_IsNoScope()
        => Assert.Empty(JsonSerializer.Deserialize<AuthorizationRequest>(NullScope)!.Scope);

    [Fact]
    public void BackChannelAuthenticationRequest_NullScope_IsNoScope()
        => Assert.Empty(JsonSerializer.Deserialize<BackChannelAuthenticationRequest>(NullScope)!.Scope);
}
