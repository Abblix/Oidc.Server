// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Primitives;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Binders;

// Driven directly: a request is answered before the binder sees a parameter sent twice, and only this way is
// the binder's own decision observable.
internal static class ModelBinderRunner
{
    internal sealed record Outcome(bool IsModelSet, object? Model, ModelStateDictionary ModelState);

    internal static async Task<Outcome> BindAsync(IModelBinder binder, Type modelType, params string[] values)
    {
        var metadata = new EmptyModelMetadataProvider().GetMetadataForType(modelType);

        var context = new DefaultModelBindingContext
        {
            ActionContext = new ActionContext(new DefaultHttpContext(), new RouteData(), new ActionDescriptor()),
            ModelMetadata = metadata,
            ModelName = "value",
            ModelState = new ModelStateDictionary(),
            ValueProvider = new SingleEntryValueProvider("value", values),
        };

        await binder.BindModelAsync(context);

        return new Outcome(context.Result.IsModelSet, context.Result.Model, context.ModelState);
    }

    // For a binder reading request headers: fed through the value provider it binds nothing, and the test
    // would report a refusal it never exercised.
    internal static async Task<Outcome> BindHeaderAsync(
        IModelBinder binder, Type modelType, string headerName, params string[] headerValues)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers[headerName] = new StringValues(headerValues);

        var context = new DefaultModelBindingContext
        {
            ActionContext = new ActionContext(httpContext, new RouteData(), new ActionDescriptor()),
            ModelMetadata = new EmptyModelMetadataProvider().GetMetadataForType(modelType),
            ModelName = headerName,
            FieldName = headerName,
            ModelState = new ModelStateDictionary(),
            ValueProvider = new SingleEntryValueProvider(headerName, []),
        };

        await binder.BindModelAsync(context);

        return new Outcome(context.Result.IsModelSet, context.Result.Model, context.ModelState);
    }

    private sealed class SingleEntryValueProvider(string name, string[] values) : IValueProvider
    {
        public bool ContainsPrefix(string prefix) => prefix == name;

        public ValueProviderResult GetValue(string key)
            => key == name
                ? new ValueProviderResult(new StringValues(values), CultureInfo.InvariantCulture)
                : ValueProviderResult.None;
    }
}
