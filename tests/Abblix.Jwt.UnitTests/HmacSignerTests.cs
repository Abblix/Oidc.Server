// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using Abblix.Jwt.Signing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7518 section 3.2: an HS256/384/512 key is at least as long as the hash output, 32/48/64 bytes.
public class HmacSignerTests
{
    private static readonly byte[] SampleData = "the quick brown fox"u8.ToArray();

    [Theory]
    [InlineData(SigningAlgorithms.HS256, 31)]
    [InlineData(SigningAlgorithms.HS384, 47)]
    [InlineData(SigningAlgorithms.HS512, 63)]
    public void Sign_WithKeyShorterThanHashOutput_Throws(string algorithm, int keyLengthBytes)
    {
        var signer = new HmacSigner(algorithm);
        var key = new OctetJsonWebKey { KeyValue = new byte[keyLengthBytes] };

        Assert.Throws<ArgumentException>(() => signer.Sign(key, SampleData));
    }

    [Theory]
    [InlineData(SigningAlgorithms.HS256, 32)]
    [InlineData(SigningAlgorithms.HS384, 48)]
    [InlineData(SigningAlgorithms.HS512, 64)]
    public void Sign_WithKeyAtMinimumLength_Succeeds(string algorithm, int keyLengthBytes)
    {
        var signer = new HmacSigner(algorithm);
        var key = new OctetJsonWebKey { KeyValue = RandomBytes(keyLengthBytes) };

        var signature = signer.Sign(key, SampleData);

        Assert.NotEmpty(signature);
    }

    // The signature is computed by hand, since the signer refuses a short key; Verify must still reject it.
    [Theory]
    [InlineData(SigningAlgorithms.HS256, 31)]
    [InlineData(SigningAlgorithms.HS384, 47)]
    [InlineData(SigningAlgorithms.HS512, 63)]
    public void Verify_WithKeyShorterThanHashOutput_ReturnsFalseEvenForCorrectSignature(
        string algorithm, int keyLengthBytes)
    {
        var key = new OctetJsonWebKey { KeyValue = RandomBytes(keyLengthBytes) };
        var legitimateSignature = ComputeHmac(algorithm, key.KeyValue, SampleData);
        var signer = new HmacSigner(algorithm);

        Assert.False(signer.Verify(key, SampleData, legitimateSignature));
    }

    [Theory]
    [InlineData(SigningAlgorithms.HS256, 32)]
    [InlineData(SigningAlgorithms.HS384, 48)]
    [InlineData(SigningAlgorithms.HS512, 64)]
    public void SignAndVerify_AtMinimumKeyLength_RoundTripsSuccessfully(
        string algorithm, int keyLengthBytes)
    {
        var signer = new HmacSigner(algorithm);
        var key = new OctetJsonWebKey { KeyValue = RandomBytes(keyLengthBytes) };

        var signature = signer.Sign(key, SampleData);

        Assert.True(signer.Verify(key, SampleData, signature));
    }

    private static byte[] RandomBytes(int length)
    {
        var bytes = new byte[length];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }

    private static byte[] ComputeHmac(string algorithm, byte[] key, byte[] data)
    {
        using HMAC hmac = algorithm switch
        {
            SigningAlgorithms.HS256 => new HMACSHA256(key),
            SigningAlgorithms.HS384 => new HMACSHA384(key),
            SigningAlgorithms.HS512 => new HMACSHA512(key),
            _ => throw new InvalidOperationException($"Unsupported HMAC algorithm: {algorithm}"),
        };
        return hmac.ComputeHash(data);
    }
}
