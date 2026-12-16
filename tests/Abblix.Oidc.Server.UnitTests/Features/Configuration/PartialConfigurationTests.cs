// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Reflection;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Configuration;

public class PartialConfigurationTests
{
    // The binder does not honour C# required: for an absent member it never calls the setter, so the
    // instance is created without the initialiser.
    [Fact]
    public void AVerificationUriLeftOutOfConfigurationNamesItself()
    {
        var options = Activator.CreateInstance<DeviceAuthorizationOptions>();

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                // A mistyped key reaches here too, since unknown keys are dropped. The other settings carry values
                // because their setters validate.
                ["DeviceCodeLength"] = "32",
                ["UserCodeLength"] = "8",
            })
            .Build();

        // The binder reads the property while binding, so a host learns at startup that the setting is missing;
        // reflection wraps the refusal.
        var wrapped = Assert.Throws<TargetInvocationException>(() => configuration.Bind(options));
        var error = Assert.IsType<InvalidOperationException>(wrapped.InnerException);
        Assert.Contains(nameof(DeviceAuthorizationOptions.VerificationUri), error.Message, StringComparison.Ordinal);
    }
}
