// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace Abblix.Oidc.Server.MinimalApi.UnitTests;

// A duration such as max_age is a whole number of seconds a duration can hold, as the MVC host and the request
// object path require.
public class FormValuesSecondsTests
{
    [Theory]
    [InlineData("0", 0)]
    [InlineData("3600", 3600)]
    public void ANumberOfSeconds_IsRead(string value, int expected)
        => Assert.Equal(TimeSpan.FromSeconds(expected), FormValues.Seconds(new StringValues(value)));

    [Fact]
    public void AnAbsentValue_IsNoDuration()
    {
        Assert.Null(FormValues.Seconds(StringValues.Empty));
        Assert.Null(FormValues.Seconds(new StringValues("")));
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("9223372036854775807")]
    [InlineData("not-a-number")]
    [InlineData("1.5")]
    [InlineData(" ")]
    public void AValueNoDurationHolds_IsMalformed(string value)
        => Assert.Throws<BadHttpRequestException>(() => FormValues.Seconds(new StringValues(value)));

    [Fact]
    public void AValueSentTwice_IsMalformed()
        => Assert.Throws<BadHttpRequestException>(() => FormValues.Seconds(new StringValues(["60", "3600"])));
}
