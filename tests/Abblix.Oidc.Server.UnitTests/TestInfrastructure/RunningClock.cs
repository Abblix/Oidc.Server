// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

/// <summary>
/// Runs a test clock on, a second at a time, for as long as the code under test waits on it.
/// </summary>
internal static class RunningClock
{
    public static async Task<T> RunWhileAsync<T>(this FakeTimeProvider clock, Task<T> call)
    {
        var token = TestContext.Current.CancellationToken;
        while (await Task.WhenAny(call, Task.Delay(TimeSpan.FromMilliseconds(50), token)) != call)
            clock.Advance(TimeSpan.FromSeconds(1));

        return await call;
    }
}
