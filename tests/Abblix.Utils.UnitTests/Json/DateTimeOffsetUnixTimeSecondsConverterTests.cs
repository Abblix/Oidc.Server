// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using Abblix.Utils.Json;

namespace Abblix.Utils.UnitTests.Json;

// A NumericDate (RFC 7519 section 2) may carry a fraction; it is dropped, since instants are kept to the second.
public class DateTimeOffsetUnixTimeSecondsConverterTests
{
    private static readonly JsonSerializerOptions Options = new() { Converters = { new DateTimeOffsetUnixTimeSecondsConverter() } };

    [Theory]
    [InlineData("1700000000", 1700000000)]
    [InlineData("1700000000.5", 1700000000)]
    [InlineData("1700000000.999", 1700000000)]
    [InlineData("-1.5", -1)]
    [InlineData("0", 0)]
    public void ANumberOfSeconds_IsTheInstantItNames_ToTheSecond(string json, long seconds)
        => Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(seconds), JsonSerializer.Deserialize<DateTimeOffset>(json, Options));

    // A caller of the serializer expects only JsonException for a malformed member
    [Theory]
    [InlineData("\"1700000000\"")]
    [InlineData("99999999999999999")]
    [InlineData("1e300")]
    [InlineData("-99999999999999999")]
    public void AUnixTimeNoInstantCanCarry_IsRefused(string json)
        => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<DateTimeOffset>(json, Options));
}
