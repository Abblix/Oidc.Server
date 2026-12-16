// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using Abblix.Utils.Validation;

// Aliased: .NET ships its own AllowedValuesAttribute in System.ComponentModel.DataAnnotations, which does not
// flatten the arrays a response_type or scope list arrives in.
using AllowedValuesAttribute = Abblix.Utils.Validation.AllowedValuesAttribute;

namespace Abblix.Utils.UnitTests;

public class ValidationAttributeTests
{
    // A reflection target: the attributes read a member's metadata to name it in a refusal, while the value judged is
    // passed to them directly.
    private sealed class Model
    {
        [JsonPropertyName("redirect_uri")]
        public string? RedirectUri { get; init; } = null;

        public string? Undecorated { get; init; } = null;
    }

    private static ValidationContext ContextFor(string memberName)
        => new(new Model()) { MemberName = memberName, DisplayName = memberName };

    private static ValidationResult? Validate(ValidationAttribute attribute, object? value, string member)
        => attribute.GetValidationResult(value, ContextFor(member));

    // Whether a member is required is a separate attribute's question: answering it here would refuse a request that
    // left an optional member out.
    [Fact]
    public void AnAbsoluteUri_TreatsAbsenceAsSomeoneElsesQuestion()
    {
        var attribute = new AbsoluteUriAttribute();

        Assert.Null(Validate(attribute, null, nameof(Model.Undecorated)));
        Assert.Null(Validate(attribute, string.Empty, nameof(Model.Undecorated)));
        Assert.Null(Validate(attribute, new Uri(string.Empty, UriKind.Relative), nameof(Model.Undecorated)));
    }

    [Fact]
    public void AnAbsoluteUri_AcceptsAnAbsoluteAddressAsStringOrUri()
    {
        var attribute = new AbsoluteUriAttribute();

        Assert.Null(Validate(attribute, "https://client.example.com/cb", nameof(Model.Undecorated)));
        Assert.Null(Validate(attribute, new Uri("https://client.example.com/cb"), nameof(Model.Undecorated)));
    }

    [Fact]
    public void AnAbsoluteUri_RefusesARelativeAddress()
    {
        var attribute = new AbsoluteUriAttribute();

        var result = Validate(attribute, "/callback", nameof(Model.Undecorated));

        Assert.NotNull(result);
        Assert.Contains("not absolute", result.ErrorMessage, StringComparison.Ordinal);
    }

    // This is the check behind "https only", so the case that matters is a well formed address that is simply plain.
    [Fact]
    public void AnAbsoluteUri_RefusesAnotherSchemeWhenOneIsDemanded()
    {
        var attribute = new AbsoluteUriAttribute(Uri.UriSchemeHttps);

        Assert.Null(Validate(attribute, "https://client.example.com/cb", nameof(Model.Undecorated)));

        var result = Validate(attribute, "http://client.example.com/cb", nameof(Model.Undecorated));
        Assert.NotNull(result);
        Assert.Contains("https", result.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void AnAbsoluteUri_RefusesAValueThatIsNotAnAddressAtAll()
    {
        var attribute = new AbsoluteUriAttribute();

        var result = Validate(attribute, 42, nameof(Model.Undecorated));

        Assert.NotNull(result);
        Assert.Contains(nameof(Int32), result.ErrorMessage, StringComparison.Ordinal);
    }

    // A refusal is read by whoever sent the request, who sent redirect_uri and has never seen the C# property.
    [Fact]
    public void AnAbsoluteUri_NamesTheMemberByItsWireName()
    {
        var result = Validate(new AbsoluteUriAttribute(), "/callback", nameof(Model.RedirectUri));

        Assert.NotNull(result);
        Assert.Contains("redirect_uri", result.ErrorMessage, StringComparison.Ordinal);
    }

    // IANA-registered protocol names are case-sensitive (see RFC 7636 section 6.2.1), so a differently-cased value is
    // one the client did not send.
    [Theory]
    [InlineData("code", true)]
    [InlineData("CODE", false)]
    public void AllowedValues_AcceptsOnlyTheExactSpelling(string value, bool accepted)
    {
        var result = Validate(new AllowedValuesAttribute("code", "id_token"), value, nameof(Model.Undecorated));

        Assert.Equal(accepted, result is null);
    }

    // Nearly every parameter this guards is OPTIONAL on the wire: refusing absence would make each one required.
    [Fact]
    public void AllowedValues_AcceptsAnAbsentValue()
        => Assert.Null(Validate(
            new AllowedValuesAttribute("code", "id_token"), null, nameof(Model.Undecorated)));

    // The refused value is whatever the client sent, so it stays out of the message.
    [Fact]
    public void AllowedValues_RefusesWhatIsNot_AndNamesTheParameter()
    {
        var attribute = new AllowedValuesAttribute("code", "id_token");

        var result = Validate(attribute, "token", nameof(Model.RedirectUri));

        Assert.NotNull(result);
        Assert.Contains("redirect_uri", result.ErrorMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("token", result.ErrorMessage, StringComparison.Ordinal);
    }

    // A request asking for two things gets neither when it may only have one of them.
    [Fact]
    public void AllowedValues_JudgesEveryElementOfAnArray()
    {
        var attribute = new AllowedValuesAttribute("code", "id_token");

        Assert.Null(Validate(attribute, new[] { "code", "id_token" }, nameof(Model.Undecorated)));
        Assert.NotNull(Validate(attribute, new[] { "code", "token" }, nameof(Model.Undecorated)));
    }

    // The nested shape is the one a response_type list takes: several requests, each of several values.
    [Fact]
    public void AllowedValues_FlattensAnArrayOfArrays()
    {
        var attribute = new AllowedValuesAttribute("code", "id_token");

        Assert.Null(Validate(
            attribute,
            new[] { new[] { "code" }, new[] { "id_token", "code" } },
            nameof(Model.Undecorated)));

        Assert.NotNull(Validate(
            attribute,
            new[] { new[] { "code" }, new[] { "token" } },
            nameof(Model.Undecorated)));
    }

    // A type the attribute cannot judge is a wiring mistake: passing it would report success on a value never looked
    // at.
    [Fact]
    public void AllowedValues_ThrowsOnATypeItCannotJudge()
        => Assert.Throws<InvalidOperationException>(
            () => Validate(new AllowedValuesAttribute("code"), 42, nameof(Model.Undecorated)));

    [Fact]
    public void ElementsRequired_RefusesACollectionWithAHoleInIt()
    {
        var attribute = new ElementsRequiredAttribute();

        Assert.True(attribute.IsValid(new[] { "a", "b" }));
        Assert.False(attribute.IsValid(new[] { "a", null }));
        Assert.True(attribute.IsValid(Array.Empty<string>()));
    }

    [Fact]
    public void ElementsRequired_LeavesANonCollectionAlone()
    {
        var attribute = new ElementsRequiredAttribute();

        Assert.True(attribute.IsValid(42));
        Assert.True(attribute.IsValid(null));
    }

    [Fact]
    public void ElementsRequired_NamesTheMemberInItsMessage()
        => Assert.Contains(
            "redirect_uris",
            new ElementsRequiredAttribute().FormatErrorMessage("redirect_uris"),
            StringComparison.Ordinal);
}
