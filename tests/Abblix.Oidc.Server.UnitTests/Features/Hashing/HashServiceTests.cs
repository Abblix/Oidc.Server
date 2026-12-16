// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Abblix.Oidc.Server.Features.Hashing;
using Xunit;
using HashAlgorithm = Abblix.Oidc.Server.Features.Hashing.HashAlgorithm;

namespace Abblix.Oidc.Server.UnitTests.Features.Hashing;

public class HashServiceTests
{
    private readonly HashService _service;

    public HashServiceTests()
    {
        _service = new HashService();
    }

    [Fact]
    public void Sha_WithSha256_ShouldReturn32Bytes()
    {
        var data = "test_data";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_WithSha512_ShouldReturn64Bytes()
    {
        var data = "test_data";

        var result = _service.Sha(HashAlgorithm.Sha512, data);

        Assert.Equal(64, result.Length);
    }

    [Fact]
    public void Sha_WithSha256_ShouldProduceDeterministicOutput()
    {
        var data = "test_data";

        var result1 = _service.Sha(HashAlgorithm.Sha256, data);
        var result2 = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(result1, result2);
    }

    [Fact]
    public void Sha_WithSha512_ShouldProduceDeterministicOutput()
    {
        var data = "test_data";

        var result1 = _service.Sha(HashAlgorithm.Sha512, data);
        var result2 = _service.Sha(HashAlgorithm.Sha512, data);

        Assert.Equal(result1, result2);
    }

    [Fact]
    public void Sha_WithDifferentInputs_ShouldProduceDifferentHashes()
    {
        var data1 = "test_data_1";
        var data2 = "test_data_2";

        var result1 = _service.Sha(HashAlgorithm.Sha256, data1);
        var result2 = _service.Sha(HashAlgorithm.Sha256, data2);

        Assert.NotEqual(result1, result2);
    }

    [Fact]
    public void Sha_DifferentAlgorithms_ShouldProduceDifferentHashes()
    {
        var data = "test_data";

        var sha256Result = _service.Sha(HashAlgorithm.Sha256, data);
        var sha512Result = _service.Sha(HashAlgorithm.Sha512, data);

        Assert.NotEqual(sha256Result.Length, sha512Result.Length);
        Assert.NotEqual(sha256Result, sha512Result.Take(32).ToArray());
    }

    [Fact]
    public void Sha_WithEmptyString_ShouldReturnValidHash()
    {
        var data = string.Empty;

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
        Assert.NotEqual(new byte[32], result);
    }

    [Fact]
    public void Sha_WithSingleCharacter_ShouldReturnValidHash()
    {
        var data = "a";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_WithVeryLongString_ShouldReturnValidHash()
    {
        var data = new string('a', 10000);

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_WithSpecialCharacters_ShouldReturnValidHash()
    {
        var data = "!@#$%^&*()_+-=[]{}|;':\",./<>?";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_WithNumericString_ShouldReturnValidHash()
    {
        var data = "1234567890";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_WithAlphanumericMixedCase_ShouldReturnValidHash()
    {
        var data = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_IsCaseSensitive()
    {
        var lowercase = "test";
        var uppercase = "TEST";

        var result1 = _service.Sha(HashAlgorithm.Sha256, lowercase);
        var result2 = _service.Sha(HashAlgorithm.Sha256, uppercase);

        Assert.NotEqual(result1, result2);
    }

    [Fact]
    public void Sha_WithUnsupportedAlgorithm_ShouldThrowArgumentOutOfRangeException()
    {
        var data = "test_data";
        var invalidAlgorithm = (HashAlgorithm)999;

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => _service.Sha(invalidAlgorithm, data));

        Assert.Equal("algorithm", exception.ParamName);
        Assert.Contains("not supported", exception.Message);
    }

    [Fact]
    public void Sha_WithSha256_ShouldMatchKnownTestVector()
    {
        // The "abc" example of FIPS 180 and its digest
        var data = "abc";
        var expected = Convert.FromHexString("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(expected, result);
    }

    [Fact]
    public void Sha_WithSha512_ShouldMatchKnownTestVector()
    {
        // The "abc" example of FIPS 180 and its digest
        var data = "abc";
        var expected = Convert.FromHexString(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

        var result = _service.Sha(HashAlgorithm.Sha512, data);

        Assert.Equal(expected, result);
    }

    [Fact]
    public void Sha_WithWhitespace_ShouldBeSensitiveToSpaces()
    {
        var noSpace = "test";
        var withSpace = "test ";

        var result1 = _service.Sha(HashAlgorithm.Sha256, noSpace);
        var result2 = _service.Sha(HashAlgorithm.Sha256, withSpace);

        Assert.NotEqual(result1, result2);
    }

    [Fact]
    public void Sha_WithNewlines_ShouldReturnValidHash()
    {
        var data = "line1\nline2\nline3";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    // Hashed as UTF-8, so the stored hash of a non-ASCII secret matches what a standard tool computes
    [Fact]
    public void ANonAsciiValueIsHashedAsItsUtf8Octets()
    {
        const string data = "pass£";

        Assert.Equal(SHA512.HashData(Encoding.UTF8.GetBytes(data)), _service.Sha(HashAlgorithm.Sha512, data));
    }

    [Fact]
    public void Sha_PkceCodeChallenge_ShouldWorkCorrectly()
    {
        // The code_verifier of the RFC 7636 appendix B example
        var codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        var result = _service.Sha(HashAlgorithm.Sha256, codeVerifier);

        Assert.Equal(32, result.Length);
        Assert.NotEqual(new byte[32], result);
    }

    [Fact]
    public void Sha_ClientSecretHashing_ShouldWorkCorrectly()
    {
        var clientSecret = "super_secret_client_secret_12345";

        var result = _service.Sha(HashAlgorithm.Sha512, clientSecret);

        Assert.Equal(64, result.Length);
        Assert.NotEqual(new byte[64], result);
    }

    [Fact]
    public void Sha_ShouldNotReturnAllZeros()
    {
        var data = "test";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.NotEqual(new byte[32], result);
        Assert.Contains(result, b => b != 0);
    }

    [Fact]
    public void Sha_WithUrlSafeCharacters_ShouldReturnValidHash()
    {
        var data = "ABCabc123-._~";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_WithRepeatedCharacters_ShouldReturnValidHash()
    {
        var data = "aaaaaaaaaa";

        var result = _service.Sha(HashAlgorithm.Sha256, data);

        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Sha_SimilarStrings_ShouldProduceDifferentHashes()
    {
        var data1 = "test1";
        var data2 = "test2";

        var result1 = _service.Sha(HashAlgorithm.Sha256, data1);
        var result2 = _service.Sha(HashAlgorithm.Sha256, data2);

        Assert.NotEqual(result1, result2);
        var diffBits = result1.Zip(result2, (a, b) => (byte)(a ^ b)).Sum(x => BitCount(x));
        Assert.True(diffBits > 100, "Avalanche effect: many bits should differ");
    }

    private static int BitCount(byte b)
    {
        var count = 0;
        while (b != 0)
        {
            count += b & 1;
            b >>= 1;
        }
        return count;
    }
}
