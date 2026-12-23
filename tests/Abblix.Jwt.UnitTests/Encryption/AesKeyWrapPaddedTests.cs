// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.Encryption;
using Xunit;

namespace Abblix.Jwt.UnitTests.Encryption;

/// <summary>
/// Known-answer tests for AES Key Wrap with Padding (RFC 5649). The two RFC 5649 section 4 vectors pin the multi-block and
/// the single-block wrapping paths byte-exact, so a value wrapped by an earlier version of this library opens.
/// </summary>
public class AesKeyWrapPaddedTests
{
    // RFC 5649 §4: the AES-192 key encryption key shared by both example vectors.
    private static readonly byte[] Rfc5649Kek =
        Convert.FromHexString("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8");

    [Theory]
    // RFC 5649 §4.1: 20 octets of key data - more than one semiblock, so the RFC 3394 rounds run.
    [InlineData(
        "c37b7e6492584340bed1220780894115 5068f738",
        "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a")]
    // RFC 5649 §4.2: 7 octets - a single padded semiblock, so the single-block AES-ECB path runs.
    [InlineData(
        "466f7250617369",
        "afbeb0f07dfbf5419200f2ccb50bb24f")]
    public void Wrap_MatchesRfc5649Vector(string plaintextHex, string expectedWrappedHex)
    {
        var plaintext = Convert.FromHexString(plaintextHex.Replace(" ", ""));
        var expectedWrapped = Convert.FromHexString(expectedWrappedHex);

        var wrapped = AesKeyWrapPadded.Wrap(Rfc5649Kek, plaintext);
        Assert.Equal(expectedWrapped, wrapped);

        Assert.True(AesKeyWrapPadded.TryUnwrap(Rfc5649Kek, wrapped, out var recovered));
        Assert.Equal(plaintext, recovered);
    }

    [Fact]
    public void TryUnwrap_TamperedValue_Fails()
    {
        var wrapped = AesKeyWrapPadded.Wrap(Rfc5649Kek, Convert.FromHexString("466f7250617369"));
        wrapped[0] ^= 0x01;

        Assert.False(AesKeyWrapPadded.TryUnwrap(Rfc5649Kek, wrapped, out var recovered));
        Assert.Null(recovered);
    }

    [Fact]
    public void TryUnwrap_WrongKey_Fails()
    {
        var wrapped = AesKeyWrapPadded.Wrap(Rfc5649Kek, Convert.FromHexString("466f7250617369"));
        var wrongKeyEncryptionKey = Convert.FromHexString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");

        Assert.False(AesKeyWrapPadded.TryUnwrap(wrongKeyEncryptionKey, wrapped, out var recovered));
        Assert.Null(recovered);
    }

    /// <summary>
    /// Every plaintext length around the padding boundaries round-trips: inside a semiblock, exactly on it, and
    /// spanning several.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(16)]
    [InlineData(20)]
    [InlineData(31)]
    [InlineData(64)]
    public void Wrap_AcrossPaddingBoundaries_RoundTrips(int plaintextLength)
    {
        var keyEncryptionKey = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        var plaintext = new byte[plaintextLength];
        for (var i = 0; i < plaintextLength; i++)
            plaintext[i] = (byte)(i * 7 + 1);

        var wrapped = AesKeyWrapPadded.Wrap(keyEncryptionKey, plaintext);

        Assert.True(AesKeyWrapPadded.TryUnwrap(keyEncryptionKey, wrapped, out var recovered));
        Assert.Equal(plaintext, recovered);
    }
}
