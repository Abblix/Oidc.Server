// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using System.Text.Json.Nodes;
using Xunit;

namespace Abblix.Oidc.UnitTests;

// A relying party detects a swapped access token or code by at_hash and c_hash. A misspelled claim name reads
// as absent, silently turning that check into a no-op.
public class TokenBindingClaimsTests
{
    private const string AccessTokenHashValue = "access-token-hash";
    private const string CodeHashValue = "code-hash";

    [Fact]
    public void AccessTokenHashRoundTrips()
    {
        var payload = new JsonWebTokenPayload(new JsonObject()) { AccessTokenHash = AccessTokenHashValue };

        Assert.Equal(AccessTokenHashValue, payload.AccessTokenHash);
    }

    [Fact]
    public void CodeHashRoundTrips()
    {
        var payload = new JsonWebTokenPayload(new JsonObject()) { CodeHash = CodeHashValue };

        Assert.Equal(CodeHashValue, payload.CodeHash);
    }

    [Fact]
    public void TheAccessorsUseTheWireNames()
    {
        var json = new JsonObject();

        _ = new JsonWebTokenPayload(json)
        {
            AccessTokenHash = AccessTokenHashValue,
            CodeHash = CodeHashValue,
        };

        Assert.Equal(AccessTokenHashValue, (string?)json[IanaClaimTypes.AtHash]);
        Assert.Equal(CodeHashValue, (string?)json[IanaClaimTypes.CHash]);
    }

    // Absent rather than empty, so a caller can tell "did not bind this" from "bound it to nothing".
    [Fact]
    public void AbsentClaimsReadAsNull()
    {
        var payload = new JsonWebTokenPayload(new JsonObject());

        Assert.Null(payload.AccessTokenHash);
        Assert.Null(payload.CodeHash);
    }

    // The two are set at different points of different flows, so a payload carrying only one is normal.
    [Fact]
    public void TheClaimsAreIndependent()
    {
        var payload = new JsonWebTokenPayload(new JsonObject()) { AccessTokenHash = AccessTokenHashValue };

        Assert.Equal(AccessTokenHashValue, payload.AccessTokenHash);
        Assert.Null(payload.CodeHash);
    }
}
