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
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests;

/// <summary>
/// A log event that names a credential takes its fingerprint.
/// </summary>
public class LoggedCredentialTests
{
    [Theory]
    [InlineData("AuthReqId")]
    [InlineData("DeviceCode")]
    [InlineData("UserCode")]
    public void EveryEventNamingACredential_TakesItsFingerprint(string name)
    {
        var parameters = typeof(LogEvents).Assembly.GetTypes()
            .SelectMany(type => type.GetMethods(
                BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic |
                BindingFlags.DeclaredOnly))
            .Where(method => method.GetCustomAttribute<LoggerMessageAttribute>() is not null)
            .SelectMany(method => method.GetParameters())
            .Where(parameter => parameter.Name == name)
            .ToArray();

        Assert.NotEmpty(parameters);
        Assert.All(parameters, parameter => Assert.Equal(typeof(Fingerprint), parameter.ParameterType));
    }
}
