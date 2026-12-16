// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Abblix.Utils.Json;

namespace Abblix.Utils.UnitTests;

public class SingleOrArrayConverterTests
{
    private readonly SingleOrArrayConverter<string> _converter = new();

    // A property after the array, as in a request object: a read past EndArray lands on it, while a top-level array
    // lets that read pass unnoticed at end of stream.
    private sealed class Dto
    {
        [JsonPropertyName("values")]
        [JsonConverter(typeof(SingleOrArrayConverter<string>))]
        public string[]? Values { get; set; }

        [JsonPropertyName("other")]
        public string? Other { get; set; }
    }

    [Theory]
    // Array value followed by another property: a read past EndArray would land on the next property name.
    [InlineData("{\"values\":[\"a\",\"b\"],\"other\":\"x\"}", new[] { "a", "b" }, "x")]
    // Array value as the last property - the read past EndArray would land on the object's EndObject.
    [InlineData("{\"other\":\"x\",\"values\":[\"a\",\"b\"]}", new[] { "a", "b" }, "x")]
    [InlineData("{\"values\":\"a\",\"other\":\"x\"}", new[] { "a" }, "x")]
    [InlineData("{\"values\":[\"a\"],\"other\":\"x\"}", new[] { "a" }, "x")]
    public void Read_ArrayInsideObject_DeserializesWithoutOverReading(
        string json, string[] expectedValues, string expectedOther)
    {
        var dto = JsonSerializer.Deserialize<Dto>(json);

        Assert.NotNull(dto);
        Assert.Equal(expectedValues, dto.Values);
        Assert.Equal(expectedOther, dto.Other);
    }

    [Theory]
    [InlineData("\"singleString\"", new[] { "singleString" })]
    [InlineData("[\"string1\", \"string2\"]", new[] { "string1", "string2" })]
    [InlineData("null", null)]
    public void Read_ValidJson_ReturnsExpectedArray(string json, string[]? expected)
    {
        var reader = new Utf8JsonReader(new ReadOnlySpan<byte>(Encoding.UTF8.GetBytes(json)));
        reader.Read();
        var result = _converter.Read(ref reader, typeof(string[]), new JsonSerializerOptions());

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("123")]
    [InlineData("{\"key\":\"value\"}")]
    public void Read_InvalidJson_ThrowsJsonException(string json)
    {
        Assert.Throws<JsonException>(() =>
        {
            var reader = new Utf8JsonReader(new ReadOnlySpan<byte>(Encoding.UTF8.GetBytes(json)));
            reader.Read();
            return _converter.Read(ref reader, typeof(string[]), new JsonSerializerOptions());
        });
    }

    [Theory]
    [InlineData(new[] { "singleString" }, "\"singleString\"")]
    [InlineData(new[] { "string1", "string2" }, "[\"string1\",\"string2\"]")]
    [InlineData(null, "null")]
    public void Write_ValidArray_WritesExpectedJson(string[]? value, string expectedJson)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
            _converter.Write(writer, value, new JsonSerializerOptions());

        var json = Encoding.UTF8.GetString(stream.ToArray());
        Assert.Equal(expectedJson, json);
    }
}
