// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Unlike other metadata the JWKS is cacheable: a copy kept for KeyRolloverPropagation never outlives rotation.
public class JwksCacheTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task Jwks_is_cacheable_for_the_rollover_propagation_window()
    {
        var client = CreateClient();

        var response = await client.GetAsync("/.well-known/jwks", TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var cacheControl = response.Headers.CacheControl;
        Assert.NotNull(cacheControl);
        Assert.True(cacheControl.Public);
        // The default KeyRolloverPropagation window
        Assert.Equal(TimeSpan.FromHours(1), cacheControl.MaxAge);
        Assert.False(cacheControl.NoStore);
        Assert.False(cacheControl.NoCache);
    }
}
