// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Transmitter;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

public sealed class PollEndpointLocatorTests
{
    private const string Issuer = "https://tr.example.com";

    // With nowhere to poll, a create asking for poll is refused and the document leaves the method out.
    [Fact]
    public void WithNeitherSource_NothingIsOffered()
    {
        var locator = LocatorOf(BareOptions());

        Assert.False(locator.IsOffered);
        Assert.Null(locator.Of("s-1"));
    }

    [Fact]
    public void WithAMappedRoute_TheMappedAddressIsUsed()
    {
        var locator = LocatorOf(BareOptions());
        _routes.ServePollAt((_, streamId) => new Uri($"{Issuer}/ssf/poll/{streamId}"));

        Assert.True(locator.IsOffered);
        Assert.Equal(new Uri($"{Issuer}/ssf/poll/s-1"), locator.Of("s-1"));
    }

    // IsOffered is what the document advertises: consulting the mapping alone, a host serving poll from its
    // own routing would tell receivers it supports push only.
    [Fact]
    public void WithAHostsOwnAddressAndNoMapping_PollIsStillOffered()
    {
        var locator = LocatorOf(BareOptions() with
        {
            PollEndpointFactory = streamId => new Uri($"https://gateway.example/pull/{streamId}"),
        });

        Assert.True(locator.IsOffered);
        Assert.Equal(new Uri("https://gateway.example/pull/s-1"), locator.Of("s-1"));
    }

    // Were the mapped address to win, a deployment naming its own would hand receivers an internal address.
    [Fact]
    public void AHostsOwnAddress_WinsOverTheMappedOne()
    {
        var locator = LocatorOf(BareOptions() with
        {
            PollEndpointFactory = streamId => new Uri($"https://gateway.example/pull/{streamId}"),
        });
        _routes.ServePollAt((_, streamId) => new Uri($"{Issuer}/ssf/poll/{streamId}"));

        Assert.Equal(new Uri("https://gateway.example/pull/s-1"), locator.Of("s-1"));
    }

    // A stream STORES its poll address, so a second mapping would split streams between two unnoticed.
    [Fact]
    public void ASecondMapping_IsRefused()
    {
        _routes.ServePollAt((_, streamId) => new Uri($"{Issuer}/ssf/poll/{streamId}"));

        Assert.Throws<InvalidOperationException>(
            () => _routes.ServePollAt((_, streamId) => new Uri($"{Issuer}/other/poll/{streamId}")));
    }

    private readonly TransmitterRoutes _routes = new();

    private PollEndpointLocator LocatorOf(SharedSignalsTransmitterOptions options)
        => new(options, _routes, new OptionsTransmitterIdentity(options));

    private static SharedSignalsTransmitterOptions BareOptions() => new() { Issuer = Issuer };
}
