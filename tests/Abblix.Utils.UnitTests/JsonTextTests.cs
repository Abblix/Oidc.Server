// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;

namespace Abblix.Utils.UnitTests;

public class JsonTextTests
{
    [Theory]
    [InlineData("""{"a":"\u00e9","\ud83d\ude00":["b",1,null,true]}""")]
    [InlineData("[]")]
    [InlineData("""{"a":""")]
    [InlineData("")]
    public void AWellPairedOrMalformedDocument_IsUnicode(string json)
        => Assert.True(JsonText.IsUnicode(Encoding.UTF8.GetBytes(json)));

    [Theory]
    [InlineData("""{"a":"\ud800"}""")]
    [InlineData("""{"a":"\udc00\ud800"}""")]
    [InlineData("""{"\ud800":1}""")]
    [InlineData("""{"a":[{"b":"\ud800"}]}""")]
    public void HalfASurrogatePair_IsNot(string json)
        => Assert.False(JsonText.IsUnicode(Encoding.UTF8.GetBytes(json)));

    // No UTF-8 sequence contains the octet 0xFF.
    [Fact]
    public void OctetsOutsideUtf8_AreNot()
        => Assert.False(JsonText.IsUnicode("\"a\""u8.ToArray().Select(octet => octet == 'a' ? (byte)0xFF : octet).ToArray()));
}
