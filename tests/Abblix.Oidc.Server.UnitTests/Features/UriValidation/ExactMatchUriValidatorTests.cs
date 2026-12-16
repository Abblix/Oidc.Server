// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Features.UriValidation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.UriValidation;

public class ExactMatchUriValidatorTests
{
    [Fact]
    public void ExactMatch_ValidUri_ReturnsTrue()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri);

        var result = validator.IsValid(validUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_DifferentUri_ReturnsFalse()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://example.com/different");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void ExactMatch_WithQueryString_Default_ReturnsFalse()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://example.com/callback?param=value");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    // RFC 6749 section 3.1.2 forbids a fragment in a redirection endpoint, and Uri equality ignores it and user info
    [Theory]
    [InlineData("https://example.com/callback#fragment")]
    [InlineData("https://example.com/callback#")]
    [InlineData("https://user@example.com/callback")]
    public void ExactMatch_WithFragmentOrUserInfo_Default_ReturnsFalse(string candidate)
    {
        var validator = new ExactMatchUriValidator(TestConstants.DefaultRedirectUri);

        Assert.False(validator.IsValid(new Uri(candidate)));
    }

    // A request_uri's fragment is the hash of its file (OIDC Registration section 2), so it takes no part in matching
    [Theory]
    [InlineData("https://rp.example.com/request.jwt#GkurKxf5T0Y")]
    [InlineData("https://rp.example.com/request.jwt#AnotherHash")]
    [InlineData("https://rp.example.com/request.jwt")]
    public void ExactMatch_RegisteredFragment_IgnoreEnabled_ReturnsTrue(string candidate)
    {
        var validator = new ExactMatchUriValidator(
            new Uri("https://rp.example.com/request.jwt#GkurKxf5T0Y"),
            ignoreQueryAndFragment: true);

        Assert.True(validator.IsValid(new Uri(candidate)));
    }

    [Theory]
    [InlineData("https://user@rp.example.com/request.jwt")]
    [InlineData("https://user@rp.example.com/request.jwt#GkurKxf5T0Y")]
    public void ExactMatch_WithUserInfo_IgnoreEnabled_ReturnsFalse(string candidate)
    {
        var validator = new ExactMatchUriValidator(
            new Uri("https://rp.example.com/request.jwt#GkurKxf5T0Y"),
            ignoreQueryAndFragment: true);

        Assert.False(validator.IsValid(new Uri(candidate)));
    }

    [Fact]
    public void ExactMatch_WithQueryString_IgnoreEnabled_ReturnsTrue()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri, ignoreQueryAndFragment: true);

        var testUri = new Uri("https://example.com/callback?param=value");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_WithFragment_IgnoreEnabled_ReturnsTrue()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri, ignoreQueryAndFragment: true);

        var testUri = new Uri("https://example.com/callback#fragment");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_WithQueryAndFragment_IgnoreEnabled_ReturnsTrue()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri, ignoreQueryAndFragment: true);

        var testUri = new Uri("https://example.com/callback?param=value#fragment");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_DifferentScheme_ReturnsFalse()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("http://example.com/callback");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void ExactMatch_DifferentHost_ReturnsFalse()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://different.com/callback");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void ExactMatch_DifferentPort_ReturnsFalse()
    {
        var validUri = new Uri("https://example.com:443/callback");
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://example.com:8443/callback");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void ExactMatch_DifferentPath_ReturnsFalse()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://example.com/callback/sub");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void ExactMatch_CaseSensitivePath_ReturnsFalse()
    {
        var validUri = new Uri("https://example.com/Callback");
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://example.com/callback");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void ExactMatch_WithTrailingSlash_Different_ReturnsFalse()
    {
        var validUri = new Uri("https://example.com/callback/");
        var validator = new ExactMatchUriValidator(validUri);

        var testUri = new Uri("https://example.com/callback");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void Constructor_WithNullUri_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new ExactMatchUriValidator(null!));
    }

    [Fact]
    public void Constructor_WithRelativeUri_ThrowsArgumentException()
    {
        var relativeUri = new Uri("/callback", UriKind.Relative);

        Assert.Throws<ArgumentException>(() => new ExactMatchUriValidator(relativeUri));
    }

    [Fact]
    public void ExactMatch_WithComplexQueryString_IgnoreEnabled_ReturnsTrue()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new ExactMatchUriValidator(validUri, ignoreQueryAndFragment: true);

        var testUri = new Uri("https://example.com/callback?param1=value1&param2=value2&param3=value%20with%20spaces");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_WithIPAddress_ValidatesCorrectly()
    {
        var validUri = new Uri("https://192.168.1.1/callback");
        var validator = new ExactMatchUriValidator(validUri);

        var result = validator.IsValid(validUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_WithLocalhost_ValidatesCorrectly()
    {
        var validUri = new Uri("http://localhost:8080/callback");
        var validator = new ExactMatchUriValidator(validUri);

        var result = validator.IsValid(validUri);

        Assert.True(result);
    }

    [Fact]
    public void ExactMatch_WithCustomScheme_ValidatesCorrectly()
    {
        var validUri = new Uri("custom-scheme://example.com/callback");
        var validator = new ExactMatchUriValidator(validUri);

        var result = validator.IsValid(validUri);

        Assert.True(result);
    }
}
