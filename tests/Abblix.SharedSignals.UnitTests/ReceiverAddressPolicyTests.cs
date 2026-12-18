// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Sockets;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// A receiver names its delivery address, so it is outside input: the policy keeps a stream from having SETs
// POSTed into the transmitter's own network.
public class ReceiverAddressPolicyTests
{
    private static ReceiverAddressPolicy Policy(params Uri[] allowed) => new(new SharedSignalsTransmitterOptions
    {
        Issuer = "https://tr.example.com",
        AllowedReceiverAddresses = allowed,
    });

    private static ReceiverAddressPolicy PolicyResolving(params IPAddress[] answers) => new(
        new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" },
        (_, _) => Task.FromResult(answers));

    [Theory]
    [InlineData("https://169.254.169.254/events")]     // cloud metadata
    [InlineData("https://127.0.0.1/events")]           // loopback
    [InlineData("https://10.1.2.3/events")]            // private
    [InlineData("https://192.168.0.5/events")]         // private
    [InlineData("https://[::1]/events")]               // loopback, IPv6
    [InlineData("https://[::ffff:169.254.169.254]/events")] // metadata behind an IPv4-mapped IPv6 address
    [InlineData("https://localhost/events")]           // internal name
    [InlineData("https://vault.internal/events")]      // internal TLD
    [InlineData("https://receiver/events")]            // single label
    [InlineData("http://receiver.example.com/events")] // cleartext
    public async Task AnAddressInsideTheNetworkIsRefused(string endpoint)
    {
        var rejection = await Policy().RejectionOf(
            new Uri(endpoint), TestContext.Current.CancellationToken);

        Assert.NotNull(rejection);
    }

    [Fact]
    public async Task AnAddressTheOperatorPermittedIsReached()
    {
        var policy = Policy(new Uri("https://10.1.2.3"));

        var rejection = await policy.RejectionOf(
            new Uri("https://10.1.2.3/events"), TestContext.Current.CancellationToken);

        Assert.Null(rejection);
    }

    [Fact]
    public async Task APermissionDoesNotCoverAnotherAddress()
    {
        var policy = Policy(new Uri("https://10.1.2.3"));

        var rejection = await policy.RejectionOf(
            new Uri("https://10.1.2.4/events"), TestContext.Current.CancellationToken);

        Assert.NotNull(rejection);
    }

    [Fact]
    public async Task AResolvedPublicAddressIsPermitted()
    {
        var policy = PolicyResolving(IPAddress.Parse("93.184.216.34"));

        var rejection = await policy.RejectionOf(
            new Uri("https://receiver.example.com/events"), TestContext.Current.CancellationToken);

        Assert.Null(rejection);
    }

    // The connection could take any answer, so every resolved address must be acceptable.
    [Fact]
    public async Task ANameResolvingToAnyPrivateAddressIsRefused()
    {
        var policy = PolicyResolving(IPAddress.Parse("93.184.216.34"), IPAddress.Parse("10.0.0.5"));

        var rejection = await policy.RejectionOf(
            new Uri("https://receiver.example.com/events"), TestContext.Current.CancellationToken);

        // Named on the private answer, not the public one: the refusal is about the address that would have let
        // the connection inside, which pins the "every answer" rule rather than "the first answer".
        Assert.NotNull(rejection);
        Assert.Contains("10.0.0.5", rejection);
    }

    [Fact]
    public async Task ANameThatDoesNotResolveIsRefused()
    {
        var policy = new ReceiverAddressPolicy(
            new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" },
            (host, _) => throw new SocketException());

        var rejection = await policy.RejectionOf(
            new Uri("https://receiver.example.com/events"), TestContext.Current.CancellationToken);

        Assert.NotNull(rejection);
    }
}
