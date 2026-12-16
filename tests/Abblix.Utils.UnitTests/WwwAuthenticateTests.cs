// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Utils.UnitTests;

public class WwwAuthenticateTests
{
    [Fact]
    public void Challenge_SchemeAlone_IsJustTheScheme()
        => Assert.Equal("Bearer", WwwAuthenticate.Challenge("Bearer"));

    // RFC 6750 Section 3.1: the challenge to a request with no credentials carries no error information.
    [Fact]
    public void Challenge_WithRealm_CarriesNoErrorAttributes()
    {
        var challenge = WwwAuthenticate.Challenge("Bearer", "https://transmitter.example");

        Assert.Equal("Bearer realm=\"https://transmitter.example\"", challenge);
        Assert.DoesNotContain("error", challenge);
    }

    [Fact]
    public void Challenge_WithError_NamesItAfterTheRealm()
        => Assert.Equal(
            "Bearer realm=\"r\", error=\"invalid_token\", error_description=\"expired\"",
            WwwAuthenticate.Challenge("Bearer", "r", "invalid_token", "expired"));

    // With no realm the error comes first, so the delimiter logic cannot assume the realm does.
    [Fact]
    public void Challenge_WithoutRealm_StartsAtTheError()
        => Assert.Equal(
            "Bearer error=\"insufficient_scope\"",
            WwwAuthenticate.Challenge("Bearer", null, "insufficient_scope", null));

    // RFC 9110 Section 5.6.4: inside a quoted-string a quotation mark and a backslash go as a quoted-pair.
    [Theory]
    [InlineData("a\"b", "a\\\"b")]
    [InlineData("a\\b", "a\\\\b")]
    [InlineData("\"", "\\\"")]
    [InlineData("back\\slash and \"quote\"", "back\\\\slash and \\\"quote\\\"")]
    public void Challenge_EscapesQuotedStringSpecials(string realm, string expected)
        => Assert.Equal($"Bearer realm=\"{expected}\"", WwwAuthenticate.Challenge("Bearer", realm));

    // An empty value is omitted: name="" would be a parameter the caller has to interpret and cannot.
    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void Challenge_EmptyRealm_IsOmitted(string? realm)
        => Assert.Equal("Bearer", WwwAuthenticate.Challenge("Bearer", realm));

    [Fact]
    public void Challenge_EmptyDescription_LeavesTheErrorAlone()
        => Assert.Equal(
            "Bearer error=\"invalid_token\"",
            WwwAuthenticate.Challenge("Bearer", null, "invalid_token", ""));

    // RFC 9110 Section 5.6.4 admits HTAB but not CR or LF, and an error description can quote what a client put in a
    // token, where a JSON string carries CR and LF perfectly well.
    [Theory]
    [InlineData("bad\r\nX-Injected: 1", "bad  X-Injected: 1")]
    [InlineData("bad\u0000nul", "bad nul")]
    [InlineData("bad\u007fdel", "bad del")]
    [InlineData("keeps\ttab", "keeps\ttab")]
    [InlineData("keeps obs-text é", "keeps obs-text é")]

    // Every END of every admitted range has a row. SP replaced by a space looks the same as SP kept, so the printable
    // range's lower end is watched by U+0021 and U+001F. char.IsControl also covers U+0080, which is obs-text.
    [InlineData("keeps tilde ~", "keeps tilde ~")]
    [InlineData("bang ! stays", "bang ! stays")]
    [InlineData("unit\u001fseparator", "unit separator")]
    [InlineData("keeps \u0080 the first obs-text", "keeps \u0080 the first obs-text")]
    public void Challenge_EmitsOnlyWhatTheGrammarAdmits(string value, string expected)
    {
        var header = WwwAuthenticate.Challenge("DPoP", ("realm", value));

        Assert.Equal($"DPoP realm=\"{expected}\"", header);
    }

    // RFC 6750 Section 3: error_description "MUST NOT include characters outside the set %x20-21 / %x23-5B /
    // %x5D-7E", narrower than the quoted-string a realm may be.
    [Theory]
    [InlineData("quote \" inside", "quote ? inside")]
    [InlineData("back \\ slash", "back ? slash")]
    [InlineData("tab\there", "tab?here")]
    [InlineData("non-ASCII \u00e9", "non-ASCII ?")]
    [InlineData("first obs-text \u0080", "first obs-text ?")]
    [InlineData("del\u007f", "del?")]
    [InlineData("unit\u001fseparator", "unit?separator")]
    [InlineData("bang ! hash # bracket [ close ] tilde ~", "bang ! hash # bracket [ close ] tilde ~")]
    public void Challenge_ErrorDescription_KeepsToTheRfc6750Set(string value, string expected)
    {
        var header = WwwAuthenticate.Challenge("Bearer", ("error", "invalid_token"), ("error_description", value));

        Assert.Equal($"Bearer error=\"invalid_token\", error_description=\"{expected}\"", header);
    }

    // RFC 6750 Section 3 holds error and scope to the same set; a client compares them, so a value outside it is
    // refused rather than altered.
    [Theory]
    [InlineData("error", "a\"b")]
    [InlineData("error", "a\\b")]
    [InlineData("error", "caf\u00e9")]
    [InlineData("error", "a\tb")]
    [InlineData("error", "a\u001fb")]
    [InlineData("error", "a\u007fb")]
    [InlineData("scope", "openid\u00e9")]
    [InlineData("scope", "a\"b")]
    [InlineData("scope", "a\u007fb")]
    [InlineData("scope", "a\u001fb")]
    [InlineData("scope", "a\\b")]
    public void Challenge_ErrorOrScopeOutsideTheRfc6750Set_IsRefused(string attribute, string value)
        => Assert.Throws<ArgumentException>(() => WwwAuthenticate.Challenge("Bearer", (attribute, value)));

    // The ends of the admitted ranges pass unchanged in an error code and a scope, the space included.
    [Theory]
    [InlineData("error", "a !#[]~ b")]
    [InlineData("scope", "openid profile urn:example:channel=HBO&urn:example:rating=G,PG-13")]
    public void Challenge_ErrorOrScopeWithinTheRfc6750Set_IsEmittedAsItStands(string attribute, string value)
        => Assert.Equal(
            $"Bearer {attribute}=\"{value}\"",
            WwwAuthenticate.Challenge("Bearer", (attribute, value)));
}
