// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests;

// A sink honouring "@" writes the members of an argument, and the member of a Sanitized is the value as it was sent
public class LogTemplateTests
{
    [Fact]
    public void NoTemplateUnfoldsASanitizedValue()
    {
        const BindingFlags Declared = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public
                                      | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

        var sanitized = (
            from assembly in BuiltAssemblies.Library
            from type in assembly.GetTypes()
            from method in type.GetMethods(Declared)
            let template = method.GetCustomAttribute<LoggerMessageAttribute>()?.Message
            where template is not null
            from parameter in method.GetParameters()
            where IsSanitized(parameter.ParameterType)
            select (Record: $"{type.Name}.{method.Name}", parameter.Name, Template: template)).ToArray();

        Assert.NotEmpty(sanitized);
        Assert.Empty(
            from entry in sanitized
            where Unfolds(entry.Template, entry.Name!)
            select $"{entry.Record}: {entry.Name}");
    }

    [Theory]
    [InlineData("{@Value}", true)]
    [InlineData("{@value,10}", true)]
    [InlineData("{@Value:l}", true)]
    [InlineData("{Value}", false)]
    [InlineData("{@Values} of {Value}", false)]
    public void ATemplateUnfoldsTheArgumentItNamesWhole(string template, bool unfolds)
        => Assert.Equal(unfolds, Unfolds(template, "Value"));

    private static bool Unfolds(string template, string name)
        => Regex.IsMatch(template, $"\\{{@{Regex.Escape(name)}[}},:]", RegexOptions.IgnoreCase);

    private static bool IsSanitized(Type type)
        => (Nullable.GetUnderlyingType(type) ?? type) == typeof(Sanitized)
           || type.IsAssignableTo(typeof(IEnumerable<Sanitized>));
}
