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

public class CompositeUriValidatorTests
{
    [Fact]
    public void Composite_WithSingleValidator_MatchingUri_ReturnsTrue()
    {
        var validUri = TestConstants.DefaultRedirectUri;
        var validator = new CompositeUriValidator(new ExactMatchUriValidator(validUri));

        var result = validator.IsValid(validUri);

        Assert.True(result);
    }

    [Fact]
    public void Composite_WithMultipleValidators_MatchingFirstUri_ReturnsTrue()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("https://example.com/callback1")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback2"))
        );

        var testUri = new Uri("https://example.com/callback1");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void Composite_WithMultipleValidators_MatchingSecondUri_ReturnsTrue()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("https://example.com/callback1")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback2"))
        );

        var testUri = new Uri("https://example.com/callback2");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void Composite_WithMultipleValidators_NoMatch_ReturnsFalse()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("https://example.com/callback1")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback2"))
        );

        var testUri = new Uri("https://example.com/callback3");
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void Composite_WithManyValidators_MatchingAny_ReturnsTrue()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("https://example.com/callback1")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback2")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback3")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback4")),
            new ExactMatchUriValidator(new Uri("https://example.com/callback5"))
        );

        var testUri = new Uri("https://example.com/callback3");
        var result = validator.IsValid(testUri);

        Assert.True(result);
    }

    [Fact]
    public void Composite_WithDifferentHosts_MatchesCorrectly()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("https://app1.example.com/callback")),
            new ExactMatchUriValidator(new Uri("https://app2.example.com/callback")),
            new ExactMatchUriValidator(new Uri("https://app3.example.com/callback"))
        );

        Assert.True(validator.IsValid(new Uri("https://app1.example.com/callback")));
        Assert.True(validator.IsValid(new Uri("https://app2.example.com/callback")));
        Assert.True(validator.IsValid(new Uri("https://app3.example.com/callback")));
        Assert.False(validator.IsValid(new Uri("https://app4.example.com/callback")));
    }

    [Fact]
    public void Composite_WithDifferentSchemes_MatchesCorrectly()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(TestConstants.DefaultRedirectUri),
            new ExactMatchUriValidator(new Uri("http://example.com/callback")),
            new ExactMatchUriValidator(new Uri("custom://example.com/callback"))
        );

        Assert.True(validator.IsValid(TestConstants.DefaultRedirectUri));
        Assert.True(validator.IsValid(new Uri("http://example.com/callback")));
        Assert.True(validator.IsValid(new Uri("custom://example.com/callback")));
        Assert.False(validator.IsValid(new Uri("ftp://example.com/callback")));
    }

    [Fact]
    public void Composite_WithMixedIgnoreQueryFragment_MatchesCorrectly()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("https://example.com/callback1"), ignoreQueryAndFragment: true),
            new ExactMatchUriValidator(new Uri("https://example.com/callback2"), ignoreQueryAndFragment: false)
        );

        Assert.True(validator.IsValid(new Uri("https://example.com/callback1?query=value")));
        Assert.True(validator.IsValid(new Uri("https://example.com/callback2")));
        Assert.False(validator.IsValid(new Uri("https://example.com/callback2?query=value")));
    }

    [Fact]
    public void Composite_EmptyValidatorList_ReturnsFalse()
    {
        var validator = new CompositeUriValidator(Array.Empty<IUriValidator>());

        var testUri = TestConstants.DefaultRedirectUri;
        var result = validator.IsValid(testUri);

        Assert.False(result);
    }

    [Fact]
    public void Composite_WithLocalhostAndProduction_MatchesBoth()
    {
        var validator = new CompositeUriValidator(
            new ExactMatchUriValidator(new Uri("http://localhost:3000/callback")),
            new ExactMatchUriValidator(TestConstants.DefaultRedirectUri)
        );

        Assert.True(validator.IsValid(new Uri("http://localhost:3000/callback")));
        Assert.True(validator.IsValid(TestConstants.DefaultRedirectUri));
        Assert.False(validator.IsValid(new Uri("http://localhost:3001/callback")));
    }
}
