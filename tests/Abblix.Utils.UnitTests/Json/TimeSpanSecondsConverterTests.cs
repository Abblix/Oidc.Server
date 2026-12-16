// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using Abblix.Utils.Json;

namespace Abblix.Utils.UnitTests.Json;

// A JSON number is what a client sends, and a quoted number is what an HTML form produces: the form-encoded
// endpoints feed that into the same converter.
public class TimeSpanSecondsConverterTests
{
    private static readonly JsonSerializerOptions Options =
        new() { Converters = { new TimeSpanSecondsConverter() } };

    [Theory]
    [InlineData("3600", 3600)]
    [InlineData("0", 0)]
    [InlineData("86400", 86400)]
    public void Read_ANumber_IsSeconds(string json, int expected)
        => Assert.Equal(TimeSpan.FromSeconds(expected), JsonSerializer.Deserialize<TimeSpan>(json, Options));

    [Fact]
    public void Read_TheLargestNumberOfSeconds_IsTheLongestDuration()
        => Assert.Equal(
            TimeSpan.FromSeconds((long)TimeSpan.MaxValue.TotalSeconds),
            JsonSerializer.Deserialize<TimeSpan>(((long)TimeSpan.MaxValue.TotalSeconds).ToString(), Options));

    [Theory]
    [InlineData("\"3600\"", 3600)]
    [InlineData("\"0\"", 0)]
    public void Read_AQuotedNumber_IsSeconds(string json, int expected)
        => Assert.Equal(TimeSpan.FromSeconds(expected), JsonSerializer.Deserialize<TimeSpan>(json, Options));

    // Reading a non-number as zero would turn a malformed lifetime into an expired one, failing far from the cause.
    [Theory]
    [InlineData("\"an hour\"")]
    [InlineData("\"\"")]
    [InlineData("true")]
    [InlineData("null")]
    [InlineData("[3600]")]
    [InlineData("-5")]
    [InlineData("\"-5\"")]
    [InlineData("9223372036854775807")]
    [InlineData("922337203686")]
    [InlineData("18446744073709551615")]
    [InlineData("300.5")]
    public void Read_AValueThatIsNotACountOfSeconds_IsRefused(string json)
        => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<TimeSpan>(json, Options));

    [Fact]
    public void Write_ADuration_EmitsWholeSeconds()
        => Assert.Equal("3600", JsonSerializer.Serialize(TimeSpan.FromHours(1), Options));

    // Rounding up would advertise a lifetime the token does not have.
    [Fact]
    public void Write_ASubSecondRemainder_IsTruncated()
        => Assert.Equal("59", JsonSerializer.Serialize(TimeSpan.FromSeconds(59.9), Options));

    [Fact]
    public void RoundTrip_PreservesWholeSeconds()
    {
        var json = JsonSerializer.Serialize(TimeSpan.FromSeconds(1234), Options);

        Assert.Equal(TimeSpan.FromSeconds(1234), JsonSerializer.Deserialize<TimeSpan>(json, Options));
    }
}
