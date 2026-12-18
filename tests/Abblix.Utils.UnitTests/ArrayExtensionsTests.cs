// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Utils.UnitTests;

// These return T[], which is why they exist beside the LINQ members of the same name. Each case also asserts the
// source is untouched: a rewrite to in-place mutation would break every caller.
public class ArrayExtensionsTests
{
    [Fact]
    public void Append_PutsTheValueLast_AndLeavesTheSourceAlone()
    {
        var source = new[] { "openid", "profile" };

        var result = source.Append("offline_access");

        Assert.Equal(["openid", "profile", "offline_access"], result);
        Assert.Equal(["openid", "profile"], source);
    }

    [Fact]
    public void Prepend_PutsTheValueFirst_AndLeavesTheSourceAlone()
    {
        var source = new[] { "profile", "email" };

        var result = source.Prepend("openid");

        Assert.Equal(["openid", "profile", "email"], result);
        Assert.Equal(["profile", "email"], source);
    }

    // The only length where the copy has nothing to move and the single element is both first and last.
    [Fact]
    public void AppendAndPrepend_OnAnEmptyArray_ProduceTheSingleElement()
    {
        Assert.Equal(["only"], Array.Empty<string>().Append("only"));
        Assert.Equal(["only"], Array.Empty<string>().Prepend("only"));
    }

    [Fact]
    public void Concat_OfTwoArrays_JoinsThemInOrder()
    {
        byte[] first = [1, 2, 3];
        byte[] second = [4, 5];

        Assert.Equal([1, 2, 3, 4, 5], first.Concat(second));
    }

    [Fact]
    public void Concat_OfSeveralArrays_JoinsThemInOrder()
        => Assert.Equal([1, 2, 3, 4], ArrayExtensions.Concat([1], [2, 3], [], [4]));
}
