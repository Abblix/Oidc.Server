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

public class UriValidatorFactoryTests
{
    [Fact]
    public void Create_WithSingleUri_ReturnsExactMatchValidator()
    {
        var uri = TestConstants.DefaultRedirectUri;

        var validator = UriValidatorFactory.Create(uri);

        Assert.IsType<ExactMatchUriValidator>(validator);
        Assert.True(validator.IsValid(uri));
    }

    [Fact]
    public void Create_WithMultipleUris_ReturnsCompositeValidator()
    {
        var uri1 = new Uri("https://example.com/callback1");
        var uri2 = new Uri("https://example.com/callback2");

        var validator = UriValidatorFactory.Create(uri1, uri2);

        Assert.IsType<CompositeUriValidator>(validator);
        Assert.True(validator.IsValid(uri1));
        Assert.True(validator.IsValid(uri2));
    }

    [Fact]
    public void Create_WithIgnoreQueryAndFragment_ValidatorIgnoresQueryAndFragment()
    {
        var baseUri = TestConstants.DefaultRedirectUri;
        var uriWithQuery = new Uri("https://example.com/callback?param=value");

        var validator = UriValidatorFactory.Create(ignoreQueryAndFragment: true, baseUri);

        Assert.True(validator.IsValid(baseUri));
        Assert.True(validator.IsValid(uriWithQuery));
    }

    [Fact]
    public void Create_WithoutIgnoreQueryAndFragment_ValidatorDoesNotIgnore()
    {
        var baseUri = TestConstants.DefaultRedirectUri;
        var uriWithQuery = new Uri("https://example.com/callback?param=value");

        var validator = UriValidatorFactory.Create(ignoreQueryAndFragment: false, baseUri);

        Assert.True(validator.IsValid(baseUri));
        Assert.False(validator.IsValid(uriWithQuery));
    }

    [Fact]
    public void Create_WithThreeUris_ValidatesAllThree()
    {
        var uri1 = new Uri("https://example.com/callback1");
        var uri2 = new Uri("https://example.com/callback2");
        var uri3 = new Uri("https://example.com/callback3");

        var validator = UriValidatorFactory.Create(uri1, uri2, uri3);

        Assert.True(validator.IsValid(uri1));
        Assert.True(validator.IsValid(uri2));
        Assert.True(validator.IsValid(uri3));
        Assert.False(validator.IsValid(new Uri("https://example.com/callback4")));
    }

    [Fact]
    public void Create_MultipleUrisWithIgnoreQueryAndFragment_AllIgnoreQueryAndFragment()
    {
        var uri1 = new Uri("https://example.com/callback1");
        var uri2 = new Uri("https://example.com/callback2");

        var validator = UriValidatorFactory.Create(ignoreQueryAndFragment: true, uri1, uri2);

        Assert.True(validator.IsValid(new Uri("https://example.com/callback1?query=1")));
        Assert.True(validator.IsValid(new Uri("https://example.com/callback2#fragment")));
    }

    [Fact]
    public void Create_WithDifferentDomains_ValidatesCorrectly()
    {
        var uri1 = new Uri("https://app1.example.com/callback");
        var uri2 = new Uri("https://app2.example.com/callback");
        var uri3 = new Uri("https://app3.example.com/callback");

        var validator = UriValidatorFactory.Create(uri1, uri2, uri3);

        Assert.True(validator.IsValid(uri1));
        Assert.True(validator.IsValid(uri2));
        Assert.True(validator.IsValid(uri3));
        Assert.False(validator.IsValid(new Uri("https://malicious.com/callback")));
    }

    [Fact]
    public void Create_WithLocalhostAndProduction_ValidatesBoth()
    {
        var localhost = new Uri("http://localhost:3000/callback");
        var production = TestConstants.DefaultRedirectUri;

        var validator = UriValidatorFactory.Create(localhost, production);

        Assert.True(validator.IsValid(localhost));
        Assert.True(validator.IsValid(production));
    }
}
