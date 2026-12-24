// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Reflection;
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
            where parameter.ParameterType == typeof(Sanitized) || parameter.ParameterType == typeof(Sanitized[])
            select (Record: $"{type.Name}.{method.Name}", parameter.Name, Template: template)).ToArray();

        Assert.NotEmpty(sanitized);
        Assert.Empty(
            from entry in sanitized
            where entry.Template.Contains($"{{@{entry.Name}", StringComparison.OrdinalIgnoreCase)
            select $"{entry.Record}: {entry.Name}");
    }
}
