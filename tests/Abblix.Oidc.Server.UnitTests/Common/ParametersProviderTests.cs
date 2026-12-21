// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common;

public class ParametersProviderTests
{
    private readonly ParametersProvider _provider = new();

    // expires_in serializes as a JSON number, on which JsonElement.GetString() throws.
    [Fact]
    public void GetParameters_RendersNumericExpiresIn()
    {
        var response = new AuthorizationResponse { ExpiresIn = TimeSpan.FromSeconds(3600) };

        var parameters = _provider.GetParameters(response);

        Assert.Contains(("expires_in", "3600"), parameters);
    }

    [Fact]
    public void GetParameters_RendersEachValueKind()
    {
        var parameters = _provider.GetParameters(new
        {
            text = "hello",
            number = 42,
            flag = true,
            missing = (string?)null,
        }).ToArray();

        Assert.Contains(("text", "hello"), parameters);
        Assert.Contains(("number", "42"), parameters);
        Assert.Contains(("flag", "true"), parameters);
        Assert.Contains(("missing", (string?)null), parameters);
    }
}
