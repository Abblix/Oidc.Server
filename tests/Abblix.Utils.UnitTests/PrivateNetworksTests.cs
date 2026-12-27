// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Diagnostics.CodeAnalysis;
using Xunit;

namespace Abblix.Utils.UnitTests;

// Ranges are probed on both edges and just outside, so a range drawn one bit too wide or too narrow fails.
[SuppressMessage("Minor Code Smell", "S1313:IP addresses should not be hardcoded",
    Justification = "The addresses are the values the guard under test judges; none of them is reached.")]
public class PrivateNetworksTests
{
    public static readonly TheoryData<string> ReservedIPv4 =
    [
        "0.0.0.0", "0.1.2.3", "0.255.255.255",
        "10.0.0.0", "10.255.255.255",
        "100.64.0.0", "100.127.255.255",
        "127.0.0.1", "127.255.255.255",
        "169.254.0.0", "169.254.255.255",
        "172.16.0.0", "172.31.255.255",
        "192.168.0.0", "192.168.255.255",
        "192.0.0.0", "192.0.0.255",
        "192.0.2.0", "192.0.2.255",
        "192.88.99.0", "192.88.99.255",
        "198.18.0.0", "198.19.255.255",
        "198.51.100.0", "198.51.100.255",
        // Registered in the IANA IPv4 Special-Purpose Address Registry after RFC 6890
        "192.31.196.0", "192.31.196.255",
        "192.52.193.0", "192.52.193.255",
        "192.175.48.0", "192.175.48.255",
        "203.0.113.0", "203.0.113.255",
        "224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.255",
    ];

    public static readonly TheoryData<string> PublicIPv4 =
    [
        "1.0.0.0", "8.8.8.8",
        "9.255.255.255", "11.0.0.0",
        "100.63.255.255", "100.128.0.0",
        "126.255.255.255", "128.0.0.0",
        "169.253.255.255", "169.255.0.0",
        "172.15.255.255", "172.32.0.0",
        "192.167.255.255", "192.169.0.0",
        "191.255.255.255", "192.0.1.0", "192.0.3.0",
        "192.88.98.255", "192.88.100.0",
        "198.17.255.255", "198.20.0.0",
        "198.51.99.255", "198.51.101.0",
        "192.31.195.255", "192.31.197.0",
        "192.52.192.255", "192.52.194.0",
        "192.175.47.255", "192.175.49.0",
        "203.0.112.255", "203.0.114.0",
        "223.255.255.255",
    ];

    public static readonly TheoryData<string> ReservedIPv6 =
    [
        "::", "::1",
        // IPv4-compatible (RFC 4291 section 2.5.5.1, deprecated) and IPv4-translated (RFC 2765) addresses
        "::2", "::808:808", "::ffff:ffff", "::ffff:0:808:808", "::ffff:0:ffff:ffff",
        // NAT64 (RFC 6052 section 2.2) carries an IPv4 address, judged as itself: a host on an IPv6-only network
        // reaches every public address through it
        "64:ff9b::", "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c000:201", "64:ff9b::ffff:ffff",
        // 6to4 is refused whatever IPv4 address it names, which says nothing of the relay a packet passes
        "2002::", "2002:808:808::", "2002:808:808:1::1", "2002:a00:1::", "2002:7f00:1::", "2002:ffff:ffff::",
        // The local-use NAT64 prefix (RFC 8215) translates to whatever the network chooses, so nothing tells what it
        // reaches
        "64:ff9b:1::", "64:ff9b:1:ffff::1",
        "100::", "100::ffff:ffff:ffff:ffff",
        // Registered in the IANA IPv6 Special-Purpose Address Registry after RFC 6890
        "100:0:0:1::", "100:0:0:1:ffff:ffff:ffff:ffff",
        "2620:4f:8000::", "2620:4f:8000:ffff::",
        "3fff::", "3fff:fff:ffff::",
        "5f00::", "5f00:ffff::",
        "2001::", "2001:1ff:ffff::",
        "2001:db8::", "2001:db8:ffff:ffff::",
        "fc00::", "fdff:ffff::",
        "fe80::", "febf:ffff::", "fe80::1%5",
        "ff00::", "ff02::1", "ffff:ffff::",
        "::ffff:192.168.1.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
    ];

    public static readonly TheoryData<string> PublicIPv6 =
    [
        "::1:0:0", "::ffff:1:0:0", "::ffff:8.8.8.8",
        "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", "64:ff9b::808:808", "64:ff9b::1:0:0",
        "ff::", "100:0:0:2::",
        "2620:4f:7fff:ffff::", "2620:4f:8001::",
        "3ffe:ffff::", "3fff:1000::",
        "5eff:ffff::", "5f01::",
        "2000:ffff::", "2001:200::",
        "2001:db7:ffff::", "2001:db9::", "2001:4860:4860::8888",
        "2001:ffff::", "2001:ffff:ffff::", "2003::",
        "fbff:ffff::", "fe00::",
        "fe7f:ffff::", "fec0::", "feff:ffff::",
    ];

    [Theory]
    [MemberData(nameof(ReservedIPv4))]
    [MemberData(nameof(ReservedIPv6))]
    public void APrivateOrReservedAddress_IsJudgedSo(string address)
        => Assert.True(PrivateNetworks.IsPrivateOrReservedAddress(IPAddress.Parse(address)));

    [Theory]
    [MemberData(nameof(PublicIPv4))]
    [MemberData(nameof(PublicIPv6))]
    public void APublicAddress_IsNotJudgedPrivateOrReserved(string address)
        => Assert.False(PrivateNetworks.IsPrivateOrReservedAddress(IPAddress.Parse(address)));

    // The registry reading of RFC 6890 refuses the NAT64 prefix and the IPv4-mapped block whatever address they
    // carry, and otherwise judges the same.
    [Theory]
    [InlineData("64:ff9b::808:808", true)]
    [InlineData("64:ff9b::a00:1", true)]
    [InlineData("2002:808:808::", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("2001:4860:4860::8888", false)]
    [InlineData("::ffff:8.8.8.8", true)]
    [InlineData("::1:ffff:808:808", false)]
    public void ASpecialPurposeAddress_IsEveryBlockOfTheRegistry(string address, bool expected)
        => Assert.Equal(expected, PrivateNetworks.IsSpecialPurposeAddress(IPAddress.Parse(address)));

    // Loopback as written is 127.0.0.0/8 and ::1: a mapped or NAT64 form of it is a block of its own.
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.255.254", true)]
    [InlineData("::1", true)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("64:ff9b::7f00:1", false)]
    [InlineData("::", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("128.0.0.1", false)]
    public void ALoopbackAddress_IsOneAsWritten(string address, bool expected)
        => Assert.Equal(expected, PrivateNetworks.IsLoopbackAddress(IPAddress.Parse(address)));

    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("64:ff9b::7f00:1", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("192.168.1.5", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("8.8.8.8", false)]
    public void TheRuleReachingLoopback_RefusesEveryOtherSpecialPurposeAddress(string address, bool refused)
        => Assert.Equal(
            refused,
            OutboundAddressRule.NoSpecialPurposeButLoopback.Refuses(IPAddress.Parse(address)));
}
