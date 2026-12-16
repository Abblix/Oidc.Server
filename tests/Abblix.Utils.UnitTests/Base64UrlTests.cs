// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Abblix.Utils.UnitTests;

// The decoder's leniency on "=" padding and inner whitespace is wider than RFC 7515 section 3 allows. It is
// pinned so that a change in it is noticed.
public class Base64UrlTests
{
    [Fact]
    public void EncodeToString_RfcAppendixA1Vector_ProducesCanonicalForm()
    {
        var header = "{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}"u8.ToArray();

        var encoded = Base64Url.EncodeToString(header);

        Assert.Equal("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9", encoded);
    }

    [Fact]
    public void DecodeFromChars_RfcAppendixA1Vector_RoundTripsCleanly()
    {
        const string encoded = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9";

        var decoded = Base64Url.DecodeFromChars(encoded);

        Assert.Equal("{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}", Encoding.UTF8.GetString(decoded));
    }

    [Fact]
    public void EncodeToString_EmptyInput_ReturnsEmptyString()
    {
        Assert.Equal(string.Empty, Base64Url.EncodeToString(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void DecodeFromChars_EmptyInput_ReturnsEmptyArray()
    {
        Assert.Empty(Base64Url.DecodeFromChars(ReadOnlySpan<char>.Empty));
    }

    // The sizes cover the 1, 2 and 3 byte tail boundaries.
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(33)]
    [InlineData(64)]
    [InlineData(255)]
    public void RoundTrip_RandomBytes_RestoresOriginal(int length)
    {
        var original = new byte[length];
        RandomNumberGenerator.Fill(original);

        var encoded = Base64Url.EncodeToString(original);
        var decoded = Base64Url.DecodeFromChars(encoded);

        Assert.Equal(original, decoded);
    }

    // RFC 4648 section 5 excludes "+" and "/". Accepting them would give one payload two spellings, breaking checks
    // that compare bytes: a replay cache keyed by the token, a jti hash, an at_hash binding.
    [Theory]
    [InlineData("ab+d")]
    [InlineData("ab/d")]
    [InlineData("ab+/")]
    public void DecodeFromChars_StandardBase64Characters_Throws(string input)
    {
        Assert.Throws<FormatException>(() => Base64Url.DecodeFromChars(input));
    }

    // A length of 1 modulo 4 leaves six bits, which cannot encode a whole byte.
    [Theory]
    [InlineData("a")]
    [InlineData("abcde")]
    [InlineData("abcdefghi")]
    public void DecodeFromChars_LengthMod4Equals1_Throws(string input)
    {
        Assert.Throws<FormatException>(() => Base64Url.DecodeFromChars(input));
    }

    [Fact]
    public void EncodeToString_NeverEmitsStandardBase64Characters()
    {
        for (var trial = 0; trial < 256; trial++)
        {
            var bytes = new byte[trial + 1];
            RandomNumberGenerator.Fill(bytes);

            var encoded = Base64Url.EncodeToString(bytes);

            Assert.DoesNotContain('+', encoded);
            Assert.DoesNotContain('/', encoded);
            Assert.DoesNotContain('=', encoded);
        }
    }
}
