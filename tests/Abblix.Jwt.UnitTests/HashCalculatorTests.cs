// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// Expected values are copied from the specifications, never recorded from this code: a self-consistent
// issuer and verifier would agree with each other and with nobody else.
public class HashCalculatorTests
{
    // The c_hash worked example of OpenID Connect Core 1.0 section 3.3.2.11.
    [Fact]
    public void CodeHash_MatchesTheSpecificationsWorkedExample()
    {
        const string code = "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk";

        Assert.Equal("LDktKdoQak3Pk0cnXxCltA", HashCalculator.Compute(SigningAlgorithms.RS256, code));
    }

    // Section 3.3.2.11 prints the at_hash of the same example.
    [Fact]
    public void AccessTokenHash_MatchesTheSpecificationsWorkedExample()
    {
        const string accessToken = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";

        Assert.Equal("77QmUPtjPfzWtF2AnpK9RQ", HashCalculator.Compute(SigningAlgorithms.RS256, accessToken));
    }

    [Theory]
    [InlineData(SigningAlgorithms.RS256, SigningAlgorithms.PS256)]
    [InlineData(SigningAlgorithms.RS256, SigningAlgorithms.ES256)]
    [InlineData(SigningAlgorithms.RS256, SigningAlgorithms.HS256)]
    [InlineData(SigningAlgorithms.RS384, SigningAlgorithms.ES384)]
    [InlineData(SigningAlgorithms.RS512, SigningAlgorithms.ES512)]
    public void AlgorithmsOfTheSameDigestSize_Agree(string first, string second)
    {
        const string value = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";

        Assert.Equal(HashCalculator.Compute(first, value), HashCalculator.Compute(second, value));
    }

    [Fact]
    public void DifferentDigestSizes_Differ()
    {
        const string value = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";

        var sha256 = HashCalculator.Compute(SigningAlgorithms.RS256, value);
        var sha384 = HashCalculator.Compute(SigningAlgorithms.RS384, value);
        var sha512 = HashCalculator.Compute(SigningAlgorithms.RS512, value);

        Assert.Equal(3, new HashSet<string?> { sha256, sha384, sha512 }.Count);
    }

    [Theory]
    [InlineData(SigningAlgorithms.RS256, 16)]
    [InlineData(SigningAlgorithms.RS384, 24)]
    [InlineData(SigningAlgorithms.RS512, 32)]
    public void ResultIsTheLeftMostHalfOfTheDigest(string algorithm, int expectedBytes)
    {
        var encoded = HashCalculator.Compute(algorithm, "any-value")!;

        Assert.Equal(expectedBytes, System.Buffers.Text.Base64Url.DecodeFromChars(encoded).Length);
    }

    [Fact]
    public void ResultIsTheLeftHalf_NotTheRight()
    {
        const string value = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
        var digest = SHA256.HashData(Encoding.ASCII.GetBytes(value));

        var expected = System.Buffers.Text.Base64Url.EncodeToString(digest.AsSpan(0, digest.Length / 2));

        Assert.Equal(expected, HashCalculator.Compute(SigningAlgorithms.RS256, value));
    }

    // Null rather than a fallback: an issuer then omits the claim and a client refuses the binding.
    [Theory]
    [InlineData(SigningAlgorithms.None)]
    [InlineData("EdDSA")]
    [InlineData("")]
    public void AlgorithmWithNoPairedDigest_YieldsNull(string algorithm)
    {
        Assert.Null(HashCalculator.Compute(algorithm, "any-value"));
    }

    // OpenID Connect Token Hash Algorithm Implementer's Guide draft 00 section 3 gives these values.
    [Theory]
    [InlineData(SigningAlgorithms.MLDsa44)]
    [InlineData(SigningAlgorithms.MLDsa65)]
    [InlineData(SigningAlgorithms.MLDsa87)]
    public void MlDsaHash_MatchesPublishedExample(string algorithm)
    {
        Assert.SkipUnless(Shake256.IsSupported, "The operating system does not provide SHAKE256.");
        const string accessToken = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL";
        Assert.Equal("sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I", HashCalculator.Compute(algorithm, accessToken));
    }

    [Theory]
    [MemberData(nameof(SigningAlgorithmsWithDigest))]
    public void AlgorithmWithPairedDigest_YieldsValue(string algorithm)
    {
        Assert.NotNull(HashCalculator.Compute(algorithm, "any-value"));
    }

    public static TheoryData<string> SigningAlgorithmsWithDigest
        => new(SigningAlgorithms.Known.Where(algorithm => algorithm != SigningAlgorithms.None
            && (MlDsaParameters.For(algorithm) is null || Shake256.IsSupported)));
}
