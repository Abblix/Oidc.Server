// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Utils.UnitTests;

public class StringExtensionsTests
{
    [Theory]
    [InlineData("openid", true)]
    [InlineData(" ", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void HasValue_AsksOnlyWhetherThereAreCharacters(string? value, bool expected)
        => Assert.Equal(expected, value.HasValue());

    [Theory]
    [InlineData("openid", true)]
    [InlineData("   ", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void NotNullOrWhiteSpace_TreatsBlankAsAbsent(string? value, bool expected)
        => Assert.Equal(expected, value.NotNullOrWhiteSpace());

    // A blank string is a value to HasValue and an absence to NotNullOrWhiteSpace: merging one into the other would
    // silently accept a whitespace-only parameter.
    [Fact]
    public void ThePredicates_DisagreeOnlyOnABlankString()
    {
        const string blank = "   ";

        Assert.True(blank.HasValue());
        Assert.False(blank.NotNullOrWhiteSpace());
    }

    [Theory]
    [InlineData("https://auth.example.com/", "/", "https://auth.example.com")]
    [InlineData("https://auth.example.com", "/", "https://auth.example.com")]
    [InlineData("token.jwt", ".jwt", "token")]
    public void TrimSuffixIfExists_RemovesTheSuffixOnlyWhenItIsThere(
        string source, string suffix, string expected)
        => Assert.Equal(expected, source.TrimSuffixIfExists(suffix));

    // An empty suffix matches the end of every string, so without a guard the source survives only by how it is
    // sliced.
    [Fact]
    public void TrimSuffixIfExists_WithAnEmptySuffix_ReturnsTheSourceUnchanged()
        => Assert.Equal("https://auth.example.com", "https://auth.example.com".TrimSuffixIfExists(string.Empty));

    // A missing fragment is refused by name: returning the source unchanged would hide the mistake in whatever
    // consumed the result.
    [Theory]
    [InlineData("https://auth.example.com/token", "/token", "?x=1", "https://auth.example.com/token?x=1")]
    [InlineData("abc", "a", "X", "aXbc")]
    public void InsertAfter_PutsTheValueRightAfterTheFragment(
        string source, string fragment, string value, string expected)
        => Assert.Equal(expected, source.InsertAfter(fragment, value));

    [Fact]
    public void InsertAfter_AFragmentThatIsNotThere_IsRefusedAndNamed()
    {
        var exception = Assert.Throws<InvalidOperationException>(
            () => "abc".InsertAfter("zzz", "X"));

        Assert.Contains("zzz", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void NotNullOrEmpty_APresentValue_IsReturnedAsIs()
        => Assert.Equal("openid", "openid".NotNullOrEmpty("scope"));

    // Naming the value is what this gives over a null-forgiving operator, where the null fails somewhere else.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NotNullOrEmpty_AnAbsentValue_ThrowsAndNamesIt(string? value)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => value.NotNullOrEmpty("scope"));

        Assert.Contains("scope", exception.Message, StringComparison.Ordinal);
    }
}
