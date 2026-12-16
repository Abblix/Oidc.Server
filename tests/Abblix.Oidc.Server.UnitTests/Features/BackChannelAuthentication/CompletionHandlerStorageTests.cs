// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System.Reflection;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

// A handler keeping its own storage could change a status without waking waiters, and the compiler allows it:
// a field initialised from a primary-constructor parameter raises no CS9107.
public class CompletionHandlerStorageTests
{
    [Fact]
    public void NoCompletionHandlerKeepsItsOwnStorage()
    {
        var handlers = typeof(AuthenticationCompletionHandler).Assembly
            .GetTypes()
            .Where(type => type.IsSubclassOf(typeof(AuthenticationCompletionHandler)))
            .ToArray();

        // The control: an empty set would pass every assertion below, and this test would then be
        // reporting on nothing at all - which reads exactly like a codebase that holds the property.
        Assert.NotEmpty(handlers);

        var offenders = handlers
            .SelectMany(type => type
                .GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.DeclaredOnly)
                .Where(field => field.FieldType == typeof(IBackChannelRequestStorage))
                .Select(field => $"{type.Name}.{field.Name}"))
            .ToArray();

        Assert.Empty(offenders);
    }
}
