// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;

namespace Abblix.Jwt;

/// <summary>
/// Provides extension methods for the <see cref="JsonObject"/> class, enhancing its usability
/// by simplifying the process of accessing and manipulating JSON properties.
/// </summary>
/// <remarks>
/// The extension methods in this class aim to streamline common tasks associated with JSON objects,
/// such as retrieving and setting properties with type safety and minimal boilerplate code. These methods
/// abstract away some of the complexities of working directly with <see cref="JsonObject"/> and <see cref="JsonNode"/>,
/// offering a more fluent and intuitive interface for developers.
/// </remarks>
public static class JsonObjectExtensions
{
    /// <summary>
    /// Retrieves the value of the specified property from a <see cref="JsonObject"/>.
    /// </summary>
    /// <param name="json">The <see cref="JsonObject"/> instance to extract the property value from.</param>
    /// <param name="name">The name of the property whose value is to be retrieved.</param>
    /// <typeparam name="T">The expected type of the property value.</typeparam>
    /// <returns>
    /// The value of the specified property if it exists and can be successfully converted to the specified type;
    /// otherwise, the default value for the type <typeparamref name="T"/>.
    /// </returns>
    /// <remarks>
    /// This method facilitates the retrieval of typed values from a JSON object, abstracting away the need
    /// for manual type checking and conversion.
    /// </remarks>
    public static T? GetProperty<T>(this JsonObject json, string name)
    {
        // Request objects are schemaless, so a wrong-typed member reads as absent rather than throwing from a getter;
        // whatever requires it then refuses in protocol language.
        return json.TryGetPropertyValue(name, out var value) && value is JsonValue typed
               && typed.TryGetValue<T>(out var result)
            ? result
            : default;
    }

    /// <summary>
    /// Sets or updates the value of a specified property in a <see cref="JsonObject"/>.
    /// </summary>
    /// <param name="json">The <see cref="JsonObject"/> instance to modify.</param>
    /// <param name="name">The name of the property to set or update.</param>
    /// <param name="value">The new value for the property. If <c>null</c>, the property is removed from the <see cref="JsonObject"/>.</param>
    /// <remarks>
    /// This method provides a convenient way to update the properties of a JSON object, allowing for
    /// the addition of new properties or the removal of existing ones by providing a <c>null</c> value.
    /// It ensures that the JSON object remains in a consistent state by avoiding the presence of null property values.
    /// </remarks>
    public static JsonObject SetProperty(this JsonObject json, string name, JsonNode? value)
    {
        if (value == null)
        {
            json.Remove(name);
        }
        else
        {
            json[name] = value;
        }

        return json;
    }
}
