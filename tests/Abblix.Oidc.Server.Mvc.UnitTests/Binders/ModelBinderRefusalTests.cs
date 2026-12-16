// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using System.Net.Http.Headers;
using Abblix.Oidc.Server.Mvc.Binders;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Binders;

// A repeated parameter reaches the binder joined by a comma ("en-US,fr-FR"), not as absent: the absent path
// needs a value provider with no entries at all.
public class ModelBinderRefusalTests
{
    [Fact]
    public async Task The_locale_binder_converts_a_single_culture_an_array_and_a_list()
    {
        var binder = new CultureInfoBinder();

        var single = await ModelBinderRunner.BindAsync(binder, typeof(CultureInfo), "en-US");
        Assert.True(single.IsModelSet);
        Assert.Equal("en-US", Assert.IsType<CultureInfo>(single.Model).Name);

        var array = await ModelBinderRunner.BindAsync(binder, typeof(CultureInfo[]), "en-US", "fr-FR");
        Assert.True(array.IsModelSet);
        Assert.Equal(["en-US", "fr-FR"], Assert.IsType<CultureInfo[]>(array.Model).Select(c => c.Name));

        var list = await ModelBinderRunner.BindAsync(binder, typeof(List<CultureInfo>), "en-US", "fr-FR");
        Assert.True(list.IsModelSet);
        Assert.Equal(["en-US", "fr-FR"], Assert.IsType<List<CultureInfo>>(list.Model).Select(c => c.Name));
    }

    // .NET builds a nameless culture from some tags and does not know others; neither names a language.
    [Theory]
    [InlineData("und")]
    [InlineData("en und")]
    [InlineData("!")]
    [InlineData("en\t")]
    [InlineData("\t")]
    public async Task The_locale_binder_records_a_failure_for_a_tag_naming_no_language(string value)
    {
        var outcome = await ModelBinderRunner.BindAsync(new CultureInfoBinder(), typeof(CultureInfo[]), value);

        Assert.False(outcome.IsModelSet);
        Assert.False(outcome.ModelState.IsValid);
    }

    [Fact]
    public async Task The_locale_binder_binds_spaces_alone_as_an_empty_list()
    {
        var outcome = await ModelBinderRunner.BindAsync(new CultureInfoBinder(), typeof(CultureInfo[]), "   ");

        Assert.True(outcome.IsModelSet);
        Assert.Empty(Assert.IsType<CultureInfo[]>(outcome.Model));
    }

    [Fact]
    public async Task The_locale_binder_records_a_failure_for_a_single_tag_naming_no_language()
    {
        var outcome = await ModelBinderRunner.BindAsync(new CultureInfoBinder(), typeof(CultureInfo), "und");

        Assert.False(outcome.IsModelSet);
        Assert.False(outcome.ModelState.IsValid);
    }

    // Silently picking one of two would decide the language the end user is shown.
    [Fact]
    public async Task The_locale_binder_records_a_failure_when_one_culture_is_expected_and_two_arrive()
    {
        var outcome = await ModelBinderRunner.BindAsync(
            new CultureInfoBinder(), typeof(CultureInfo), "en-US", "fr-FR");

        Assert.False(outcome.IsModelSet);
        Assert.False(outcome.ModelState.IsValid);
    }

    // Recording an error for an absent value would turn every omitted optional parameter into a rejected request.
    [Fact]
    public async Task A_binder_given_no_value_leaves_the_model_unset_and_records_nothing()
    {
        foreach (var (binder, modelType) in new (Microsoft.AspNetCore.Mvc.ModelBinding.IModelBinder, Type)[]
                 {
                     (new CultureInfoBinder(), typeof(CultureInfo)),
                     (new JsonSerializerModelBinder(), typeof(string[])),
                     (new SecondsToTimeSpanModelBinder(), typeof(TimeSpan)),
                 })
        {
            var outcome = await ModelBinderRunner.BindAsync(binder, modelType);

            Assert.False(outcome.IsModelSet);
            Assert.True(outcome.ModelState.IsValid);
            Assert.Empty(outcome.ModelState);
        }
    }

    // Two values joined by a comma are not a JSON document, so a claims request the client never made is refused.
    [Fact]
    public async Task The_json_binder_deserializes_one_value_and_records_a_failure_when_two_arrive()
    {
        var binder = new JsonSerializerModelBinder();

        var bound = await ModelBinderRunner.BindAsync(binder, typeof(string[]), """["a","b"]""");
        Assert.True(bound.IsModelSet);
        Assert.Equal(["a", "b"], Assert.IsType<string[]>(bound.Model));

        var repeated = await ModelBinderRunner.BindAsync(binder, typeof(string[]), """["a"]""", """["b"]""");
        Assert.False(repeated.IsModelSet);
        Assert.False(repeated.ModelState.IsValid);
    }

    // A lifetime picked from two candidates could make a token live longer than the client asked for.
    [Fact]
    public async Task The_seconds_binder_converts_one_value_and_records_a_failure_when_two_arrive()
    {
        var binder = new SecondsToTimeSpanModelBinder();

        var bound = await ModelBinderRunner.BindAsync(binder, typeof(TimeSpan), "300");
        Assert.True(bound.IsModelSet);
        Assert.Equal(TimeSpan.FromMinutes(5), bound.Model);

        var repeated = await ModelBinderRunner.BindAsync(binder, typeof(TimeSpan), "300", "600");
        Assert.False(repeated.IsModelSet);
        Assert.False(repeated.ModelState.IsValid);
    }

    // The Authorization field is not a list (RFC 9110 sections 11.6.2 and 5.3), so lines are neither joined
    // nor judged here.
    [Theory]
    [InlineData("Bearer some-token")]
    [InlineData("=bad")]
    [InlineData("Bearer some-token", "DPoP some-token")]
    [InlineData("Basic a", "Basic b", "Basic c")]
    [InlineData("", "Bearer some-token")]
    public async Task The_authorization_header_binder_binds_every_line_apart(params string[] lines)
    {
        var outcome = await ModelBinderRunner.BindHeaderAsync(
            new AuthenticationHeaderBinder(), typeof(IReadOnlyList<string>), "Authorization", lines);

        Assert.True(outcome.IsModelSet);
        Assert.Equal(lines, Assert.IsType<string[]>(outcome.Model));
    }
}
