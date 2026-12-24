// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common;

public class CodeChallengeTests
{
    // The worked example of RFC 7636 Appendix B.
    [Fact]
    public void S256_MatchesTheWorkedExampleOfTheSpecification()
    {
        Assert.Equal(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            CodeChallenge.Calculate(CodeChallengeMethods.S256, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    // The verifier of RFC 7636 Appendix B under SHA-512, computed outside this library.
    [Fact]
    public void S512_IsTheBase64UrlOfTheSha512OfTheVerifier()
    {
        Assert.Equal(
            "gF6OL6GcjNWj0_70FLf0hrPaehhw-bZdlX_UytXqksUpQdbsb34wySChXvpivpSVbgF5a7PLad6hekkGrqW2Nw",
            CodeChallenge.Calculate(CodeChallengeMethods.S512, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    [Fact]
    public void Plain_IsTheVerifierItself()
    {
        Assert.Equal("verifier", CodeChallenge.Calculate(CodeChallengeMethods.Plain, "verifier"));
    }

    [Fact]
    public void AnUnknownMethod_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => CodeChallenge.Calculate("S384", "verifier"));
    }

    // draft-ietf-oauth-v2-1-17 section 4.1.1, RFC 7636 sections 4.1 and 4.2: verifier and challenge are each
    // 43*128unreserved, unreserved being ALPHA / DIGIT / "-" / "." / "_" / "~".
    [Theory]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")]
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")]
    [InlineData("gF6OL6GcjNWj0_70FLf0hrPaehhw-bZdlX_UytXqksUpQdbsb34wySChXvpivpSVbgF5a7PLad6hekkGrqW2Nw")]
    [InlineData("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ.-_~0123456789")]
    public void IsWellFormed_AcceptsTheSyntaxOfTheSpecification(string value)
    {
        Assert.True(CodeChallenge.IsWellFormed(value));
    }

    // The padding and the two characters base64 has and base64url has not are outside the unreserved set.
    [Theory]
    [InlineData(42, 'a')]
    [InlineData(129, 'a')]
    [InlineData(0, 'a')]
    [InlineData(43, '=')]
    [InlineData(43, '+')]
    [InlineData(43, '/')]
    [InlineData(43, ' ')]
    [InlineData(43, 'é')]
    public void IsWellFormed_RefusesALengthOrACharacterOutsideTheSyntax(int length, char last)
    {
        var value = length == 0 ? string.Empty : new string('a', length - 1) + last;

        Assert.False(CodeChallenge.IsWellFormed(value));
    }

    [Theory]
    [InlineData(43)]
    [InlineData(128)]
    public void IsWellFormed_AcceptsBothBoundsOfTheLength(int length)
    {
        Assert.True(CodeChallenge.IsWellFormed(new string('a', length)));
    }
}
