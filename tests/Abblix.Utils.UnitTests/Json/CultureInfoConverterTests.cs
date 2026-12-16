// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Globalization;
using System.Text.Json;
using Abblix.Utils.Json;

namespace Abblix.Utils.UnitTests.Json;

// The converter maps the invariant culture to null and back, and the two directions must agree or a value survives
// one leg and not the other.
public class CultureInfoConverterTests
{
    private static readonly JsonSerializerOptions Options = new() { Converters = { new CultureInfoConverter() } };

    [Theory]
    [InlineData("\"en\"", "en")]
    [InlineData("\"en-US\"", "en-US")]
    [InlineData("\"ru-RU\"", "ru-RU")]
    public void Read_ALanguageTag_ProducesThatCulture(string json, string expectedName)
    {
        var culture = JsonSerializer.Deserialize<CultureInfo>(json, Options);

        Assert.NotNull(culture);
        Assert.Equal(expectedName, culture.Name);
    }

    // Called directly: JsonSerializer answers null for a reference type before calling a converter that does not
    // handle null, while ArrayConverter reaches this arm by calling the element converter itself.
    [Fact]
    public void Read_ANullElement_ProducesTheInvariantCulture()
    {
        var reader = new Utf8JsonReader("null"u8);
        reader.Read();

        var culture = new CultureInfoConverter().Read(ref reader, typeof(CultureInfo), Options);

        Assert.Same(CultureInfo.InvariantCulture, culture);
    }

    [Fact]
    public void Read_ThroughTheArrayConverter_BindsEveryTag()
    {
        var options = new JsonSerializerOptions
        {
            Converters = { new ArrayConverter<CultureInfo, CultureInfoConverter>() },
        };

        var cultures = JsonSerializer.Deserialize<CultureInfo[]>("[\"en-US\",\"ru-RU\"]", options);

        Assert.NotNull(cultures);
        Assert.Equal(["en-US", "ru-RU"], cultures.Select(c => c.Name));
    }

    // A wrong JSON type is a malformed request, not an unknown culture.
    [Theory]
    [InlineData("42")]
    [InlineData("true")]
    [InlineData("[\"en\"]")]
    public void Read_ATokenOfTheWrongType_IsRefused(string json)
        => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<CultureInfo>(json, Options));

    [Fact]
    public void Write_ACulture_EmitsItsName()
        => Assert.Equal("\"en-US\"", JsonSerializer.Serialize(new CultureInfo("en-US"), Options));

    // The invariant culture is the absence of a preference, so it is written as null, not as its empty name.
    [Fact]
    public void Write_TheInvariantCulture_EmitsNull()
        => Assert.Equal("null", JsonSerializer.Serialize(CultureInfo.InvariantCulture, Options));

    [Theory]
    [InlineData("en")]
    [InlineData("en-US")]
    public void RoundTrip_PreservesTheTag(string name)
    {
        var json = JsonSerializer.Serialize(new CultureInfo(name), Options);
        var back = JsonSerializer.Deserialize<CultureInfo>(json, Options);

        Assert.NotNull(back);
        Assert.Equal(name, back.Name);
    }
}
