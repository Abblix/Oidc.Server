// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using Abblix.Oidc.Server.Mvc.Binders;
using Abblix.Oidc.Server.Mvc.Model;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Binders;

/// <summary>
/// The binders MVC picks once the library is added to an application: a culture of the application's own model binds
/// as .NET names it, and the language tags of a protocol parameter have to name a language.
/// </summary>
public class HostCultureBindingTests
{
    private sealed record HostModel(
        CultureInfo? Single, CultureInfo[]? Array, List<CultureInfo>? List, IEnumerable<CultureInfo>? Sequence)
    {
        [ModelBinder(typeof(CultureInfoBinder))]
        public CultureInfo[]? Named { get; init; }
    }

    /// <summary>
    /// A provider an application derives from the library's, which reads "default" as German.
    /// </summary>
    private sealed class HostBinder : CultureInfoBinder
    {
        protected override bool TryParse(Type type, StringValues values, out object? result)
            => base.TryParse(type, (string?)values == "default" ? "de" : values, out result);
    }

    [Theory]
    [InlineData(nameof(HostModel.Single), "und", "und")]
    [InlineData(nameof(HostModel.Array), "und", "und")]
    [InlineData(nameof(HostModel.Array), "en und", "en", "und")]
    [InlineData(nameof(HostModel.Array), "en\t", "en")]
    [InlineData(nameof(HostModel.List), "en und", "en", "und")]
    [InlineData(nameof(HostModel.Sequence), "en und", "en", "und")]
    [InlineData(nameof(HostModel.Named), "en und", "en", "und")]
    public async Task A_culture_of_a_hosts_own_model_binds_as_dotnet_names_it(
        string property, string value, params string[] expected)
        => AssertBound(expected, await BindAsync(typeof(HostModel), property, value));

    private static void AssertBound(string[] expected, ModelBinderRunner.Outcome outcome)
    {
        Assert.Equal(0, outcome.ModelState.ErrorCount);
        var bound = outcome.Model is CultureInfo single
            ? [single]
            : Assert.IsAssignableFrom<IEnumerable<CultureInfo>>(outcome.Model);
        Assert.Equal(expected.Select(name => new CultureInfo(name)), bound);
    }

    [Theory]
    [InlineData(typeof(HostModel), nameof(HostModel.Single), "default", "de")]
    [InlineData(typeof(HostModel), nameof(HostModel.Array), "default", "de")]
    [InlineData(typeof(HostModel), nameof(HostModel.Array), "en und", "en", "und")]
    [InlineData(typeof(AuthorizationRequest), nameof(AuthorizationRequest.UiLocales), "default", "de")]
    public async Task A_provider_derived_from_the_librarys_reads_every_culture_itself(
        Type model, string property, string value, params string[] expected)
        => AssertBound(expected, await BindAsync(
            model, property, value, services => services.Configure<MvcOptions>(InsertHostBinder)));

    /// <summary>
    /// The library's provider comes ahead of those an application registered before it.
    /// </summary>
    [Theory]
    [InlineData("en und", 1)]
    [InlineData("en fr", 0)]
    public async Task A_provider_registered_before_the_library_is_not_asked_about_a_protocol_parameter(
        string value, int errors)
    {
        var outcome = await BindAsync(
            typeof(AuthorizationRequest), nameof(AuthorizationRequest.UiLocales), value,
            before: services => services.Configure<MvcOptions>(InsertHostBinder));

        Assert.Equal(errors, outcome.ModelState.ErrorCount);
    }

    private static void InsertHostBinder(MvcOptions options)
        => options.ModelBinderProviders.Insert(0, new HostBinder());

    [Theory]
    [InlineData(typeof(AuthorizationRequest), nameof(AuthorizationRequest.UiLocales))]
    [InlineData(typeof(AuthorizationRequest), nameof(AuthorizationRequest.ClaimsLocales))]
    [InlineData(typeof(EndSessionRequest), nameof(EndSessionRequest.UiLocales))]
    public async Task A_tag_naming_no_language_fails_a_protocol_parameter(Type model, string property)
    {
        Assert.Equal(1, (await BindAsync(model, property, "en und")).ModelState.ErrorCount);
        Assert.Equal(0, (await BindAsync(model, property, "en fr")).ModelState.ErrorCount);
    }

    private static async Task<ModelBinderRunner.Outcome> BindAsync(
        Type model,
        string property,
        string value,
        Action<IServiceCollection>? after = null,
        Action<IServiceCollection>? before = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        before?.Invoke(services);
        services.AddOidcMvc();
        after?.Invoke(services);
        await using var provider = services.BuildServiceProvider();

        var metadata = provider.GetRequiredService<IModelMetadataProvider>().GetMetadataForProperty(model, property);
        var binder = provider.GetRequiredService<IModelBinderFactory>().CreateBinder(
            new ModelBinderFactoryContext { Metadata = metadata });
        return await ModelBinderRunner.BindAsync(binder, metadata.ModelType, value);
    }
}
