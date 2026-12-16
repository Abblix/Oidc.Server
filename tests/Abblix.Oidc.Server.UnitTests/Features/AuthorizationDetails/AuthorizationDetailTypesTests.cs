// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.AuthorizationDetails;

public class AuthorizationDetailTypesTests
{
    // RFC 9396 section 12 compares strings without normalisation; ignoring case would silently admit, as a baseline,
    // a type nobody requested
    [Fact]
    public void NamedBy_ComparesTypesAsText()
    {
        var named = AuthorizationDetailTypes.NamedBy(
            new JsonArray(
                new JsonObject { ["type"] = "payment_initiation" },
                new JsonObject { ["type"] = "Payment_Initiation" }));

        Assert.Equal(2, named.Count);
        Assert.Contains("payment_initiation", named);
        Assert.DoesNotContain("PAYMENT_INITIATION", named);
    }

    // Dropping narrows a baseline and so admits less; the grant side of a comparison has to refuse instead
    [Fact]
    public void NamedBy_DropsWhatItCannotRead()
    {
        var named = AuthorizationDetailTypes.NamedBy(
            new JsonArray(
                JsonValue.Create("payment_initiation"),
                new JsonObject { ["actions"] = new JsonArray(JsonValue.Create("initiate")) },
                new JsonObject { ["type"] = "account_information" }));

        Assert.Equal("account_information", Assert.Single(named));
    }

    [Fact]
    public void NamedBy_NamesNothingForANullArray()
    {
        Assert.Empty(AuthorizationDetailTypes.NamedBy(null));
    }
}
