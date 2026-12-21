// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.RandomGenerators;

public class ExpiringIdentifierTests
{
    private static readonly DateTimeOffset ExpiresAt = new(2026, 9, 29, 12, 30, 15, TimeSpan.Zero);

    [Fact]
    public void TheInstantAnIdentifierExpires_IsReadBackFromIt()
    {
        var identifier = ExpiringIdentifier.Compose("random-part", ExpiresAt);

        Assert.True(ExpiringIdentifier.TryReadExpiry(identifier, out var expiresAt));
        Assert.Equal(ExpiresAt, expiresAt);
        Assert.StartsWith("random-part", identifier, StringComparison.Ordinal);
    }

    // An identifier from a host's own generator, or one issued without an instant, states no expiry.
    [Theory]
    [InlineData("a-device-code-this-server-never-issued")]
    [InlineData("random-part.")]
    [InlineData("random-part.not!base64")]
    [InlineData("random-part.AAAA")]
    // The largest instant eight bytes hold, past any date
    [InlineData("random-part.f_________8")]
    // The smallest, before any date
    [InlineData("random-part.gAAAAAAAAAA")]
    [InlineData("")]
    public void AnIdentifierNotCarryingAnInstant_StatesNoExpiry(string identifier)
        => Assert.False(ExpiringIdentifier.TryReadExpiry(identifier, out _));

    [Fact]
    public void TheInstantsAtTheEdgesOfTheDates_AreReadAndThoseBeyondAreNot()
    {
        var first = DateTimeOffset.MinValue.ToUnixTimeSeconds();
        var last = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

        Assert.True(ExpiringIdentifier.TryReadExpiry(WithSeconds(first), out var earliest));
        Assert.Equal(first, earliest.ToUnixTimeSeconds());
        Assert.True(ExpiringIdentifier.TryReadExpiry(WithSeconds(last), out var latest));
        Assert.Equal(last, latest.ToUnixTimeSeconds());

        Assert.False(ExpiringIdentifier.TryReadExpiry(WithSeconds(first - 1), out _));
        Assert.False(ExpiringIdentifier.TryReadExpiry(WithSeconds(last + 1), out _));
    }

    private static string WithSeconds(long seconds)
    {
        Span<byte> instant = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(instant, seconds);
        return "random-part." + Base64Url.EncodeToString(instant);
    }
}
