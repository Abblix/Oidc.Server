// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Features.Storages.Proto.Mappers;
using Google.Protobuf.WellKnownTypes;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

public class JsonNodeExtensionsTests
{
    [Fact]
    public void ObjectToProtoValue_Null_ReturnsNull()
    {
        var result = ((object?)null).ToValue();

        Assert.Null(result);
    }

    [Fact]
    public void ProtoValueToObject_Null_ReturnsNull()
    {
        var result = ((Value?)null).ToObject();

        Assert.Null(result);
    }

    [Fact]
    public void ObjectToProtoValue_Bool_RoundTrip()
    {
        var value = true;

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.BoolValue, proto.KindCase);
        Assert.IsType<bool>(result);
        Assert.Equal(value, result);
    }

    [Fact]
    public void ObjectToProtoValue_String_RoundTrip()
    {
        var value = "test@example.com";

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.StringValue, proto.KindCase);
        Assert.IsType<string>(result);
        Assert.Equal(value, result);
    }

    [Theory]
    [InlineData(42)]
    [InlineData(0)]
    [InlineData(-100)]
    [InlineData(int.MaxValue)]
    [InlineData(int.MinValue)]
    public void ObjectToProtoValue_Int_PreservesType(int value)
    {
        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.NumberValue, proto.KindCase);
        Assert.IsType<int>(result);
        Assert.Equal(value, result);
    }

    [Theory]
    [InlineData(42L)]
    [InlineData(long.MaxValue)]
    [InlineData(long.MinValue)]
    public void ObjectToProtoValue_Long_PreservesType(long value)
    {
        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.NumberValue, proto.KindCase);

        if (value is >= int.MinValue and <= int.MaxValue)
        {
            Assert.IsType<int>(result);
            Assert.Equal((int)value, result);
        }
        else
        {
            Assert.IsType<long>(result);
            Assert.Equal(value, result);
        }
    }

    [Theory]
    [InlineData(3.14)]
    [InlineData(-2.5)]
    [InlineData(0.001)]
    public void ObjectToProtoValue_Double_RoundTrip(double value)
    {
        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.NumberValue, proto.KindCase);
        Assert.IsType<double>(result);
        Assert.Equal(value, (double)result, 0.0001);
    }

    [Fact]
    public void ObjectToProtoValue_Float_ConvertsToDouble()
    {
        var value = 3.14f;

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.NumberValue, proto.KindCase);
        Assert.IsType<double>(result);
        Assert.Equal(value, (double)result, 0.0001);
    }

    [Fact]
    public void ObjectToProtoValue_Decimal_ConvertsToDouble()
    {
        var value = 123.456m;

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.NumberValue, proto.KindCase);
        Assert.IsType<double>(result);
        Assert.Equal((double)value, (double)result, 0.0001);
    }

    [Fact]
    public void ObjectToProtoValue_JsonObject_RoundTrip()
    {
        var value = new JsonObject
        {
            ["name"] = "John",
            ["age"] = 42,
            ["active"] = true
        };

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.StructValue, proto.KindCase);
        Assert.IsType<JsonObject>(result);

        var jsonResult = (JsonObject)result;
        Assert.Equal("John", jsonResult["name"]!.GetValue<string>());
        Assert.Equal(42, jsonResult["age"]!.GetValue<int>());
        Assert.True(jsonResult["active"]!.GetValue<bool>());
    }

    [Fact]
    public void ObjectToProtoValue_Array_RoundTrip()
    {
        object[] value = ["apple", "banana", "cherry"];

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        Assert.Equal(Value.KindOneofCase.ListValue, proto.KindCase);
        Assert.IsType<object[]>(result);

        var arrayResult = (object[])result;
        Assert.Equal(3, arrayResult.Length);
        Assert.Equal("apple", arrayResult[0]);
        Assert.Equal("banana", arrayResult[1]);
        Assert.Equal("cherry", arrayResult[2]);
    }

    [Fact]
    public void ObjectToProtoValue_MixedArray_PreservesTypes()
    {
        object[] value = ["text", 42, true, 3.14];

        var proto = value.ToValue();
        var result = proto.ToObject();

        Assert.NotNull(proto);
        var arrayResult = (object[])result!;
        Assert.Equal(4, arrayResult.Length);
        Assert.IsType<string>(arrayResult[0]);
        Assert.Equal("text", arrayResult[0]);
        Assert.IsType<int>(arrayResult[1]);
        Assert.Equal(42, arrayResult[1]);
        Assert.True(Assert.IsType<bool>(arrayResult[2]));
        Assert.IsType<double>(arrayResult[3]);
        Assert.Equal(3.14, (double)arrayResult[3], 0.0001);
    }

    [Fact]
    public void ToProtoStruct_Null_ReturnsNull()
    {
        var result = ((JsonObject?)null).ToStruct();

        Assert.Null(result);
    }

    [Fact]
    public void ToJsonObject_Null_ReturnsNull()
    {
        var result = ((Struct?)null).ToJsonObject();

        Assert.Null(result);
    }

    [Fact]
    public void ToProtoStruct_EmptyObject_RoundTrip()
    {
        var jsonObject = new JsonObject();

        var proto = jsonObject.ToStruct();
        var result = proto.ToJsonObject();

        Assert.NotNull(proto);
        Assert.NotNull(result);
        Assert.Empty(result);
    }

    [Fact]
    public void ToProtoStruct_NestedObject_RoundTrip()
    {
        var jsonObject = new JsonObject
        {
            ["user"] = new JsonObject
            {
                ["name"] = "John Doe",
                ["email"] = "john@example.com",
                ["settings"] = new JsonObject
                {
                    ["theme"] = "dark",
                    ["notifications"] = true
                }
            },
            ["roles"] = new JsonArray("admin", "user")
        };

        var proto = jsonObject.ToStruct();
        var result = proto.ToJsonObject();

        Assert.NotNull(proto);
        Assert.NotNull(result);

        var user = result["user"]!.AsObject();
        Assert.Equal("John Doe", user["name"]!.GetValue<string>());
        Assert.Equal("john@example.com", user["email"]!.GetValue<string>());

        var settings = user["settings"]!.AsObject();
        Assert.Equal("dark", settings["theme"]!.GetValue<string>());
        Assert.True(settings["notifications"]!.GetValue<bool>());

        var roles = result["roles"]!.AsArray();
        Assert.Equal(2, roles.Count);
        Assert.Equal("admin", roles[0]!.GetValue<string>());
        Assert.Equal("user", roles[1]!.GetValue<string>());
    }

    [Fact]
    public void ObjectArrayToProtoListValue_Null_ReturnsNull()
    {
        var result = ((object[]?)null).ToListValue();

        Assert.Null(result);
    }

    [Fact]
    public void ProtoListValueToObjectArray_Null_ReturnsNull()
    {
        var result = ((ListValue?)null).ToObjectArray();

        Assert.Null(result);
    }

    [Fact]
    public void ObjectArrayToProtoListValue_Empty_RoundTrip()
    {
        var array = Array.Empty<object>();

        var proto = array.ToListValue();
        var result = proto.ToObjectArray();

        Assert.NotNull(proto);
        Assert.NotNull(result);
        Assert.Empty(result);
    }

    [Fact]
    public void ObjectArrayToProtoListValue_StringArray_RoundTrip()
    {
        object[] array = ["en-US", "en-GB", "en"];

        var proto = array.ToListValue();
        var result = proto.ToObjectArray();

        Assert.NotNull(proto);
        Assert.NotNull(result);
        Assert.Equal(3, result.Length);
        Assert.Equal("en-US", result[0]);
        Assert.Equal("en-GB", result[1]);
        Assert.Equal("en", result[2]);
    }

    [Fact]
    public void ObjectArrayToProtoListValue_NumberArray_PreservesIntType()
    {
        object[] array = [1, 2, 3, 42, 100];

        var proto = array.ToListValue();
        var result = proto.ToObjectArray();

        Assert.NotNull(proto);
        Assert.NotNull(result);
        Assert.Equal(5, result.Length);

        foreach (var item in result)
        {
            Assert.IsType<int>(item);
        }

        Assert.Equal(1, result[0]);
        Assert.Equal(42, result[3]);
    }

    [Fact]
    public void ObjectArrayToProtoListValue_ComplexArray_RoundTrip()
    {
        object[] array =
        [
            "text",
            42,
            true,
            new JsonObject { ["nested"] = "value" }
        ];

        var proto = array.ToListValue();
        var result = proto.ToObjectArray();

        Assert.NotNull(proto);
        Assert.NotNull(result);
        Assert.Equal(4, result.Length);
        Assert.IsType<string>(result[0]);
        Assert.IsType<int>(result[1]);
        Assert.IsType<bool>(result[2]);
        Assert.IsType<JsonObject>(result[3]);

        var nested = (JsonObject)result[3];
        Assert.Equal("value", nested["nested"]!.GetValue<string>());
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.0)]
    [InlineData(42.0)]
    [InlineData(-5.0)]
    public void NumberTypePreservation_WholeNumberDouble_BecomesInt(double value)
    {
        var proto = Value.ForNumber(value);
        var result = proto.ToObject();

        Assert.IsType<int>(result);
        Assert.Equal((int)value, result);
    }

    [Theory]
    [InlineData(1.5)]
    [InlineData(3.14159)]
    [InlineData(-2.7)]
    public void NumberTypePreservation_FractionalDouble_StaysDouble(double value)
    {
        var proto = Value.ForNumber(value);
        var result = proto.ToObject();

        Assert.IsType<double>(result);
        Assert.Equal(value, (double)result, 0.0001);
    }

    [Fact]
    public void NumberTypePreservation_LargeWholeNumber_BecomesLong()
    {
        var value = int.MaxValue + 1000.0;

        var proto = Value.ForNumber(value);
        var result = proto.ToObject();

        Assert.IsType<long>(result);
        Assert.Equal((long)value, result);
    }

    [Fact]
    public void DictionaryRoundTrip_PreservesValuesAndTheirTypes()
    {
        var source = new Dictionary<string, object>
        {
            ["sub"] = "user-1",
            ["email_verified"] = true,
            ["auth_time"] = 1700000000L,
            ["issued_ticks"] = 9_000_000_000L,
            ["score"] = 1.5,
        };

        var result = source.ToStruct().ToDictionary();

        Assert.Equal("user-1", result["sub"]);
        Assert.True((bool)result["email_verified"]);
        Assert.Equal(1.5, result["score"]);

        // Protobuf carries numbers as doubles, so the way back picks the narrowest whole type that holds
        // the value: a timestamp written as a long comes back an int.
        Assert.Equal(1700000000, result["auth_time"]);
        Assert.Equal(9_000_000_000L, result["issued_ticks"]);
    }

    [Fact]
    public void ToStruct_OfNothing_ProducesAnEmptyStruct()
        => Assert.Empty(((IDictionary<string, object>?)null).ToStruct().Fields);

    [Fact]
    public void ToDictionary_OfNothing_ProducesAnEmptyDictionary()
        => Assert.Empty(((Struct?)null).ToDictionary());
}
