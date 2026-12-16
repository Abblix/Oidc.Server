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

public class AuthorizationDetailTests
{
    // RFC 9396 section 2.2 example types / actions reused across fixtures.
    private const string PaymentInitiationType = "payment_initiation";
    private const string InitiateAction = "initiate";


    [Fact]
    public void IanaClaimTypes_AuthorizationDetails_Constant_HasExpectedWireValue()
    {
        Assert.Equal("authorization_details", IanaClaimTypes.AuthorizationDetails);
    }

    [Fact]
    public void TypedAccessors_ReadFromUnderlyingJson()
    {
        var json = (JsonObject)JsonNode.Parse(
            """
            {
              "type": "payment_initiation",
              "locations": ["https://api.bank.example/payments"],
              "actions": ["initiate", "status"],
              "datatypes": ["iban"],
              "identifier": "txn-4521",
              "privileges": ["read", "write"]
            }
            """)!;
        var detail = new AuthorizationDetail(json);

        Assert.Equal(PaymentInitiationType, detail.Type);
        Assert.Equal(["https://api.bank.example/payments"], detail.Locations);
        Assert.Equal([InitiateAction, "status"], detail.Actions);
        Assert.Equal(["iban"], detail.Datatypes);
        Assert.Equal("txn-4521", detail.Identifier);
        Assert.Equal(["read", "write"], detail.Privileges);
    }

    [Fact]
    public void TypedSetters_MutateUnderlyingJsonInPlace()
    {
        var json = new JsonObject();
        var detail = new AuthorizationDetail(json)
        {
            Type = PaymentInitiationType,
            Actions = [InitiateAction, "status"],
        };

        Assert.Equal(PaymentInitiationType, json["type"]?.GetValue<string>());
        Assert.IsType<JsonArray>(json["actions"]);
        Assert.Equal(2, json["actions"]!.AsArray().Count);

        Assert.Same(json, detail.Json);
    }

    [Fact]
    public void TypeSpecificMembers_AccessedDirectlyViaJson()
    {
        var json = (JsonObject)JsonNode.Parse(
            """
            {
              "type": "payment_initiation",
              "actions": ["initiate"],
              "instructedAmount": { "currency": "EUR", "amount": "500.00" },
              "creditorAccount": { "iban": "DE02100100109307118603" },
              "lineItems": [{ "id": "li-1", "qty": 2 }, { "id": "li-2", "qty": 1 }]
            }
            """)!;
        var detail = new AuthorizationDetail(json);

        Assert.Equal(PaymentInitiationType, detail.Type);
        Assert.Equal([InitiateAction], detail.Actions);
        Assert.Equal("EUR", detail.Json["instructedAmount"]?["currency"]?.GetValue<string>());
        Assert.Equal("500.00", detail.Json["instructedAmount"]?["amount"]?.GetValue<string>());
        Assert.Equal("DE02100100109307118603", detail.Json["creditorAccount"]?["iban"]?.GetValue<string>());
        Assert.IsType<JsonArray>(detail.Json["lineItems"]);
        Assert.Equal(2, detail.Json["lineItems"]?.AsArray().Count);
    }

    [Fact]
    public void Payload_AuthorizationDetails_ReadsArrayFromUnderlyingClaim()
    {
        var json = new JsonObject
        {
            [IanaClaimTypes.AuthorizationDetails] = JsonNode.Parse(
                """
                [
                  { "type": "payment_initiation", "actions": ["initiate"], "amount": "500.00" },
                  { "type": "account_information", "locations": ["https://api.bank.example/accounts"] }
                ]
                """),
        };
        var payload = new JsonWebTokenPayload(json);

        var details = payload.AuthorizationDetails?.ToArray();

        Assert.NotNull(details);
        Assert.Equal(2, details.Length);

        Assert.Equal(PaymentInitiationType, details[0].Type);
        Assert.Equal([InitiateAction], details[0].Actions);
        Assert.Equal("500.00", details[0].Json["amount"]?.GetValue<string>());

        Assert.Equal("account_information", details[1].Type);
        Assert.Equal(["https://api.bank.example/accounts"], details[1].Locations);
    }

    [Fact]
    public void Payload_AuthorizationDetails_SetterBuildsArrayFromWrappers()
    {
        var details = new[]
        {
            new AuthorizationDetail((JsonObject)JsonNode.Parse(
                """
                { "type": "payment_initiation", "actions": ["initiate"],
                  "instructedAmount": { "currency": "EUR", "amount": "500.00" } }
                """)!),
            new AuthorizationDetail(new JsonObject())
            {
                Type = "account_information",
                Locations = ["https://api.bank.example/accounts"],
            },
        };

        var payload = new JsonWebTokenPayload(new JsonObject())
        {
            AuthorizationDetails = details,
        };

        Assert.IsType<JsonArray>(payload.Json[IanaClaimTypes.AuthorizationDetails]);

        var round = payload.AuthorizationDetails?.ToArray();

        Assert.NotNull(round);
        Assert.Equal(2, round.Length);
        Assert.Equal(PaymentInitiationType, round[0].Type);
        Assert.Equal([InitiateAction], round[0].Actions);
        Assert.Equal("EUR", round[0].Json["instructedAmount"]?["currency"]?.GetValue<string>());
        Assert.Equal("account_information", round[1].Type);
        Assert.Equal(["https://api.bank.example/accounts"], round[1].Locations);
    }

    [Fact]
    public void Payload_AuthorizationDetails_SetNullRemovesClaim()
    {
        var payload = new JsonWebTokenPayload(new JsonObject())
        {
            AuthorizationDetails =
            [
                new AuthorizationDetail(new JsonObject()) { Type = "x" }
            ],
        };
        Assert.True(payload.Json.ContainsKey(IanaClaimTypes.AuthorizationDetails));

        payload.AuthorizationDetails = null;

        Assert.False(payload.Json.ContainsKey(IanaClaimTypes.AuthorizationDetails));
        Assert.Null(payload.AuthorizationDetails);
    }

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{ "authorization_details": null }""")]
    [InlineData("""{ "authorization_details": "not-an-array" }""")]
    [InlineData("""{ "authorization_details": { "type": "payment_initiation" } }""")]
    public void Payload_AuthorizationDetails_AbsentOrMalformedYieldsNull(string wire)
    {
        var json = (JsonObject)JsonNode.Parse(wire)!;
        var payload = new JsonWebTokenPayload(json);

        Assert.Null(payload.AuthorizationDetails);
    }

    // authorization_details is schemaless JSON from the request: a getter throwing on a wrong type would turn
    // an invalid_authorization_details refusal into an unhandled exception in a host's per-type validator.
    [Theory]
    [InlineData("""{ "type": 123 }""")]
    [InlineData("""{ "type": true }""")]
    [InlineData("""{ "type": ["payment_initiation"] }""")]
    [InlineData("""{ "type": { "name": "payment_initiation" } }""")]
    [InlineData("""{ "type": null }""")]
    public void AuthorizationDetail_AMemberOfTheWrongJsonType_ReadsAsUnstated(string wire)
    {
        var detail = new AuthorizationDetail((JsonObject)JsonNode.Parse(wire)!);

        Assert.Null(detail.Type);
    }

    // A single string reading as a one-element list is deliberate: the member can carry it, so it is not a
    // wrong type.
    [Fact]
    public void AuthorizationDetail_MembersOfTheWrongJsonType_DoNotThrow()
    {
        var wire = """
                   {
                     "type": "payment_initiation",
                     "locations": 7,
                     "actions": "initiate",
                     "identifier": 42
                   }
                   """;

        var detail = new AuthorizationDetail((JsonObject)JsonNode.Parse(wire)!);

        Assert.Equal(PaymentInitiationType, detail.Type);
        Assert.Empty(detail.Locations ?? []);
        Assert.Equal([InitiateAction], detail.Actions);
        Assert.Null(detail.Identifier);
    }

    // RFC 9396 section 2.2 defines these members as arrays of strings, so a validator narrowing one to a
    // single value must still write an array.
    [Theory]
    [InlineData("locations", "https://api.bank.example/payments")]
    [InlineData("actions", InitiateAction)]
    [InlineData("datatypes", "contacts")]
    [InlineData("privileges", "admin")]
    public void AuthorizationDetail_ArrayMemberWithOneValue_IsWrittenAsAnArray(string member, string value)
    {
        var detail = new AuthorizationDetail(new JsonObject { ["type"] = PaymentInitiationType });

        switch (member)
        {
            case "locations": detail.Locations = [value]; break;
            case "actions": detail.Actions = [value]; break;
            case "datatypes": detail.Datatypes = [value]; break;
            case "privileges": detail.Privileges = [value]; break;
            default: throw new ArgumentOutOfRangeException(nameof(member), member, "Unknown array member");
        }

        Assert.Equal($$"""{"type":"{{PaymentInitiationType}}","{{member}}":["{{value}}"]}""",
            detail.Json.ToJsonString());
    }

    // RFC 9396 section 2.2 makes these members optional, so absence is how "none" is said.
    [Fact]
    public void AuthorizationDetail_ArrayMemberSetToEmpty_RemovesTheMember()
    {
        var detail = new AuthorizationDetail(new JsonObject
        {
            ["type"] = PaymentInitiationType,
            ["locations"] = new JsonArray("https://api.bank.example/payments"),
        });

        detail.Locations = [];

        Assert.Equal($$"""{"type":"{{PaymentInitiationType}}"}""", detail.Json.ToJsonString());
        Assert.Null(detail.Locations);
    }

    // NotNullIfNotNull promises callers that only a null array answers null, which the compiler cannot check.
    [Fact]
    public void ToTypedArray_AnswersNullOnlyForANullArray()
    {
        Assert.Null(((JsonArray?)null).ToTypedArray());

        Assert.Empty(new JsonArray().ToTypedArray());

        // Nothing here is a JSON object, so every element is dropped and the result is empty rather
        // than null.
        Assert.Empty(new JsonArray(JsonValue.Create(PaymentInitiationType), JsonValue.Create(1)).ToTypedArray());

        var readable = new JsonArray(new JsonObject { ["type"] = PaymentInitiationType });
        Assert.Equal(PaymentInitiationType, Assert.Single(readable.ToTypedArray()).Type);
    }
}
