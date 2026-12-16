// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.SecurityEvents.Delivery;
using Xunit;

namespace Abblix.SecurityEvents.UnitTests;

public class ReplayIdentifierTests
{
    // Unescaped, "https://op.example.com" with "a:b" and "https://op.example.com:a" with "b" read the same, so one
    // provider's token would silently reserve another's identifier.
    [Fact]
    public void TwoPairsThatWouldCollideUnescaped_ComposeToDifferentValues()
    {
        var first = ReplayIdentifier.ForToken("https://op.example.com", "a:b");
        var second = ReplayIdentifier.ForToken("https://op.example.com:a", "b");

        Assert.NotEqual(first, second);
    }

    // The control for TwoPairsThatWouldCollideUnescaped_ComposeToDifferentValues: its inequality means something
    // only if the same pair composes to the same value.
    [Fact]
    public void TheSamePair_ComposesToTheSameValue()
    {
        var first = ReplayIdentifier.ForToken("https://op.example.com", "jti-1");
        var second = ReplayIdentifier.ForToken("https://op.example.com", "jti-1");

        Assert.Equal(first, second);
    }

    // One provider must not be able to burn another's identifiers.
    [Fact]
    public void TheSameTokenIdUnderTwoIssuers_ComposesToDifferentValues()
    {
        var first = ReplayIdentifier.ForToken("https://op.example.com", "jti-1");
        var second = ReplayIdentifier.ForToken("https://other.example.com", "jti-1");

        Assert.NotEqual(first, second);
    }
}
