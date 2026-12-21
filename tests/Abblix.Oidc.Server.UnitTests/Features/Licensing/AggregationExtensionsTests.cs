// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;

using Abblix.Oidc.Server.Features.Licensing;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

// The two read null differently: Greater as positive infinity (no limit), Lesser as negative infinity
public class AggregationExtensionsTests
{
    [Fact]
    public void Greater_BothNull_ReturnsNull()
    {
        var result = ((int?)null).Greater(null);

        Assert.Null(result);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(100)]
    [InlineData(-50)]
    public void Greater_CurrentValueNull_ReturnsNull(int accumulatorValue)
    {
        var result = ((int?)accumulatorValue).Greater(null);

        Assert.Null(result);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(100)]
    [InlineData(-50)]
    public void Greater_AccumulatorNull_ReturnsNull(int currentValue)
    {
        var result = ((int?)null).Greater(currentValue);

        Assert.Null(result);
    }

    [Theory]
    [InlineData(5, 10, 10)]
    [InlineData(100, 200, 200)]
    [InlineData(-50, -10, -10)]
    public void Greater_CurrentValueLarger_ReturnsCurrentValue(int accumulatorValue, int currentValue, int expected)
    {
        var result = ((int?)accumulatorValue).Greater(currentValue);

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData(10, 5, 10)]
    [InlineData(200, 100, 200)]
    [InlineData(-10, -50, -10)]
    [InlineData(50, 50, 50)]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S4144",
        Justification = "Shares implementation with Greater_CurrentValueLarger by design; adds the equality edge case which is the behaviour under test.")]
    public void Greater_AccumulatorLargerOrEqual_ReturnsAccumulatorValue(int accumulatorValue, int currentValue, int expected)
    {
        var result = ((int?)accumulatorValue).Greater(currentValue);

        Assert.Equal(expected, result);
    }

    [Fact]
    public void Greater_WithDateTimeOffset_WorksCorrectly()
    {
        DateTimeOffset? earlier = TimeProvider.System.GetUtcNow();
        DateTimeOffset? later = earlier.Value.AddDays(1);

        var result = earlier.Greater(later);

        Assert.Equal(later, result);
    }

    [Fact]
    public void Lesser_BothNull_ReturnsNull()
    {
        var result = ((int?)null).Lesser(null);

        Assert.Null(result);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(100)]
    [InlineData(-50)]
    public void Lesser_AccumulatorNull_ReturnsCurrentValue(int currentValue)
    {
        var result = ((int?)currentValue).Lesser(null);

        Assert.Equal(currentValue, result);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(100)]
    [InlineData(-50)]
    public void Lesser_CurrentValueNull_ReturnsAccumulator(int accumulatorValue)
    {
        var result = ((int?)null).Lesser(accumulatorValue);

        Assert.Equal(accumulatorValue, result);
    }

    [Theory]
    [InlineData(10, 5, 5)]
    [InlineData(200, 100, 100)]
    [InlineData(-10, -50, -50)]
    public void Lesser_CurrentValueSmaller_ReturnsCurrentValue(int accumulatorValue, int currentValue, int expected)
    {
        var result = ((int?)accumulatorValue).Lesser(currentValue);

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData(5, 10, 5)]
    [InlineData(100, 200, 100)]
    [InlineData(-50, -10, -50)]
    [InlineData(50, 50, 50)]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S4144",
        Justification = "Shares implementation with Lesser_CurrentValueSmaller by design; adds the equality edge case which is the behaviour under test.")]
    public void Lesser_AccumulatorSmallerOrEqual_ReturnsAccumulatorValue(int accumulatorValue, int currentValue, int expected)
    {
        var result = ((int?)accumulatorValue).Lesser(currentValue);

        Assert.Equal(expected, result);
    }

    [Fact]
    public void Lesser_WithDateTimeOffset_ReturnsEarlierDate()
    {
        DateTimeOffset? earlier = TimeProvider.System.GetUtcNow();
        DateTimeOffset? later = earlier.Value.AddDays(1);

        var result = later.Lesser(earlier);

        Assert.Equal(earlier, result);
    }

    [Fact]
    public void Join_BothNull_ReturnsNull()
    {
        var result = ((HashSet<string>?)null).Join(null);

        Assert.Null(result);
    }

    [Fact]
    public void Join_CurrentNull_ReturnsAccumulator()
    {
        var accumulator = new HashSet<string>(StringComparer.Ordinal) { "issuer1", "issuer2" };

        var result = accumulator.Join(null);

        Assert.Same(accumulator, result);
    }

    [Fact]
    public void Join_AccumulatorNull_ReturnsCurrent()
    {
        var current = new HashSet<string>(StringComparer.Ordinal) { "issuer1", "issuer2" };

        var result = ((HashSet<string>?)null).Join(current);

        Assert.Same(current, result);
    }

    [Fact]
    public void Join_TwoSetsWithUniqueElements_ReturnsUnion()
    {
        var accumulator = new HashSet<string>(StringComparer.Ordinal) { "issuer1", "issuer2" };
        var current = new HashSet<string>(StringComparer.Ordinal) { "issuer3", "issuer4" };

        var result = accumulator.Join(current);

        Assert.NotNull(result);
        Assert.Equal(4, result.Count);
        Assert.Contains("issuer1", result);
        Assert.Contains("issuer2", result);
        Assert.Contains("issuer3", result);
        Assert.Contains("issuer4", result);
    }

    [Fact]
    public void Join_TwoSetsWithDuplicates_ReturnsUniqueElements()
    {
        var accumulator = new HashSet<string>(StringComparer.Ordinal) { "issuer1", "issuer2", "issuer3" };
        var current = new HashSet<string>(StringComparer.Ordinal) { "issuer2", "issuer3", "issuer4" };

        var result = accumulator.Join(current);

        Assert.NotNull(result);
        Assert.Equal(4, result.Count);
        Assert.Contains("issuer1", result);
        Assert.Contains("issuer2", result);
        Assert.Contains("issuer3", result);
        Assert.Contains("issuer4", result);
    }

    [Fact]
    public void Join_PreservesComparerFromAccumulator()
    {
        var accumulator = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ISSUER1", "issuer2" };
        var current = new HashSet<string>(StringComparer.Ordinal) { "issuer1", "ISSUER3" };

        var result = accumulator.Join(current);

        Assert.NotNull(result);
        Assert.Equal(StringComparer.OrdinalIgnoreCase, result.Comparer);
        Assert.Equal(3, result.Count);
    }

    [Fact]
    public void Join_WithEmptySets_WorksCorrectly()
    {
        var empty1 = new HashSet<string>(StringComparer.Ordinal);
        var empty2 = new HashSet<string>(StringComparer.Ordinal);
        var nonEmpty = new HashSet<string>(StringComparer.Ordinal) { "issuer1" };

        var result1 = empty1.Join(empty2);
        Assert.NotNull(result1);
        Assert.Empty(result1);

        var result2 = empty1.Join(nonEmpty);
        Assert.NotNull(result2);
        Assert.Single(result2);
        Assert.Contains("issuer1", result2);

        var result3 = nonEmpty.Join(empty2);
        Assert.NotNull(result3);
        Assert.Single(result3);
        Assert.Contains("issuer1", result3);
    }

    [Fact]
    public void Join_CreatesNewSet_DoesNotModifyOriginals()
    {
        var accumulator = new HashSet<string>(StringComparer.Ordinal) { "issuer1", "issuer2" };
        var current = new HashSet<string>(StringComparer.Ordinal) { "issuer3", "issuer4" };
        var accumulatorCountBefore = accumulator.Count;
        var currentCountBefore = current.Count;

        var result = accumulator.Join(current);

        Assert.NotSame(accumulator, result);
        Assert.NotSame(current, result);
        Assert.Equal(accumulatorCountBefore, accumulator.Count);
        Assert.Equal(currentCountBefore, current.Count);
    }

    [Fact]
    public void AggregationExtensions_IntegrationTest_SimulateLicenseMerging()
    {
        int? clientLimit1 = 10;
        int? clientLimit2 = 20;

        DateTimeOffset? expiresAt1 = TimeProvider.System.GetUtcNow().AddDays(30);
        DateTimeOffset? expiresAt2 = TimeProvider.System.GetUtcNow().AddDays(60);

        var validIssuers1 = new HashSet<string>(StringComparer.Ordinal) { "https://issuer1.com", "https://issuer2.com" };
        var validIssuers2 = new HashSet<string>(StringComparer.Ordinal) { "https://issuer2.com", "https://issuer3.com" };

        var mergedClientLimit = clientLimit1.Greater(clientLimit2);
        var mergedExpiresAt = expiresAt1.Lesser(expiresAt2);
        var mergedValidIssuers = validIssuers1.Join(validIssuers2);

        Assert.Equal(20, mergedClientLimit);
        Assert.Equal(expiresAt1, mergedExpiresAt);
        Assert.NotNull(mergedValidIssuers);
        Assert.Equal(3, mergedValidIssuers.Count);
        Assert.Contains("https://issuer1.com", mergedValidIssuers);
        Assert.Contains("https://issuer2.com", mergedValidIssuers);
        Assert.Contains("https://issuer3.com", mergedValidIssuers);
    }

    [Fact]
    public void AggregationExtensions_WithUnlimitedLicense_TreatsNullAsInfinity()
    {
        int? limitedClientLimit = 10;
        int? unlimitedClientLimit = null;

        var result = limitedClientLimit.Greater(unlimitedClientLimit);

        Assert.Null(result);
    }
}
