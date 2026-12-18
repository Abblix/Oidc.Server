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

public sealed class ManagementEndpointLocatorTests
{
    private const string Issuer = "https://tr.example.com";
    private const string Route = "/stream";

    [Fact]
    public void WithNeitherSource_ThereIsNoAddress()
    {
        var locator = LocatorOf(BareOptions());

        Assert.Null(locator.Of(Route));
    }

    [Fact]
    public void WithMappedRoutes_TheMappedAddressIsUsed()
    {
        var locator = LocatorOf(BareOptions());
        _routes.ServeManagementAt((_, route) => new Uri($"{Issuer}/ssf{route}"));

        Assert.Equal(new Uri($"{Issuer}/ssf/stream"), locator.Of(Route));
    }

    // A host naming a source serves the API where this deployment does not map it.
    [Fact]
    public void WithAHostsOwnSourceAndNoMapping_TheAddressIsStillNamed()
    {
        var locator = LocatorOf(BareOptions() with
        {
            ManagementEndpointFactory = route => new Uri($"https://gateway.example{route}"),
        });

        Assert.Equal(new Uri("https://gateway.example/stream"), locator.Of(Route));
    }

    // Routes mapped internally and reached through a gateway: the gateway must be advertised.
    [Fact]
    public void WithBothSources_TheHostsSourceWins()
    {
        var locator = LocatorOf(BareOptions() with
        {
            ManagementEndpointFactory = route => new Uri($"https://gateway.example{route}"),
        });
        _routes.ServeManagementAt((_, route) => new Uri($"{Issuer}/ssf{route}"));

        Assert.Equal(new Uri("https://gateway.example/stream"), locator.Of(Route));
    }

    // Replacing a mapping would make the addresses a receiver cached depend on when each call ran.
    [Fact]
    public void ASecondMapping_IsRefused()
    {
        _routes.ServeManagementAt((_, route) => new Uri($"{Issuer}/ssf{route}"));

        Assert.Throws<InvalidOperationException>(
            () => _routes.ServeManagementAt((_, route) => new Uri($"{Issuer}/other{route}")));
    }

    // Reference resolution would lose the base's path: a rooted route REPLACES it, and a relative one drops
    // its last segment unless the base ends in a slash.
    [Theory]
    [InlineData("https://gateway.example/ssf", "/stream")]
    [InlineData("https://gateway.example/ssf/", "/stream")]
    [InlineData("https://gateway.example/ssf", "stream")]
    [InlineData("https://gateway.example/ssf/", "stream")]
    public void UnderABase_KeepsThePathInEverySpelling(string @base, string route)
    {
        var of = ManagementEndpointLocator.Under(new Uri(@base));

        Assert.Equal(new Uri("https://gateway.example/ssf/stream"), of(route));
    }


    // Compared as text: Uri equality ignores a default port, yet the document publishes the address verbatim.
    [Theory]
    [InlineData("https://gateway.example/ssf", "https://gateway.example/ssf/stream")]
    [InlineData("https://gateway.example:8443/ssf", "https://gateway.example:8443/ssf/stream")]
    public void UnderABase_ThePublishedTextCarriesNoPortTheHostDidNotWrite(string @base, string expected)
    {
        var of = ManagementEndpointLocator.Under(new Uri(@base));

        Assert.Equal(expected, of(Route).OriginalString);
    }

    // A canary: escaping the segment or reference resolution would mangle the colon first, a bare
    // subjects:add reading as a scheme.
    [Fact]
    public void UnderABase_ARouteCarryingAColonSurvives()
    {
        var of = ManagementEndpointLocator.Under(new Uri("https://gateway.example/ssf"));

        Assert.Equal(new Uri("https://gateway.example/ssf/subjects:add"), of("/subjects:add"));
    }

    // Refused rather than tidied or dropped: either way a receiver would cache an address the host did not
    // write. An empty segment comes from joining two pieces that both carry the slash.
    [Theory]
    [InlineData("/ssf", UriKind.Relative)]
    [InlineData("https://gateway.example/ssf?v=1", UriKind.Absolute)]
    [InlineData("https://gateway.example/ssf#top", UriKind.Absolute)]
    [InlineData("https://gateway.example//ssf", UriKind.Absolute)]
    public void UnderABaseThatCannotBeUsed_IsRefused(string @base, UriKind kind)
    {
        Assert.Throws<ArgumentException>(() => ManagementEndpointLocator.Under(new Uri(@base, kind)));
    }

    private readonly TransmitterRoutes _routes = new();

    private ManagementEndpointLocator LocatorOf(SharedSignalsTransmitterOptions options)
        => new(options, _routes, new OptionsTransmitterIdentity(options));

    private static SharedSignalsTransmitterOptions BareOptions() => new() { Issuer = Issuer };
}
