// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Utils.UnitTests;

// Both arms are asserted: a combinator taking the wrong branch does not fail where it is written, it hands the
// caller a success where a failure was due, and the request proceeds on it.
public class ResultExtensionsTests
{
    // Not a string like the success: the arms are told apart by type, so two arms of one type cannot say which is
    // carried, and every accessor answers yes.
    private sealed record Refusal(string Reason);

    private static readonly Refusal Failure = new("refused");

    [Fact]
    public void Ensure_ASatisfiedPredicate_KeepsTheValue()
    {
        var result = "openid".Ensure(scope => scope.Length > 0, Failure);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("openid", value);
    }

    [Fact]
    public void Ensure_AnUnsatisfiedPredicate_ProducesTheFailure()
    {
        var result = string.Empty.Ensure(scope => scope.Length > 0, Failure);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(Failure, failure);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EnsureAsync_AwaitsTheValueThenAppliesThePredicate(bool satisfied)
    {
        var result = await Task.FromResult(satisfied ? "openid" : string.Empty)
            .EnsureAsync(scope => scope.Length > 0, Failure);

        Assert.Equal(satisfied, result.TryGetSuccess(out _));
    }

    [Fact]
    public void FailIfNull_APresentValue_Succeeds()
    {
        var result = "openid".FailIfNull(Failure);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("openid", value);
    }

    [Fact]
    public void FailIfNull_AnAbsentValue_ProducesTheFailure()
    {
        var result = ((string?)null).FailIfNull(Failure);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(Failure, failure);
    }

    // The lambda overload exists so that an expensive failure is built only when it is needed.
    [Fact]
    public void FailIfNull_WithALambda_DoesNotBuildTheFailureOnSuccess()
    {
        var built = 0;

        var result = "openid".FailIfNull(() => { built++; return Failure; });

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(0, built);
    }

    [Fact]
    public void FailIfNull_WithALambda_BuildsTheFailureOnlyWhenAbsent()
    {
        var built = 0;

        var result = ((string?)null).FailIfNull(() => { built++; return Failure; });

        Assert.True(result.TryGetFailure(out _));
        Assert.Equal(1, built);
    }

    [Theory]
    [InlineData("openid")]
    [InlineData(null)]
    public async Task FailIfNullAsync_AwaitsThenChecks(string? value)
    {
        var result = await Task.FromResult(value).FailIfNullAsync(Failure);

        Assert.Equal(value is not null, result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData("openid")]
    [InlineData(null)]
    public async Task FailIfNullAsync_WithALambda_AwaitsThenChecks(string? value)
    {
        var result = await Task.FromResult(value).FailIfNullAsync(() => Failure);

        Assert.Equal(value is not null, result.TryGetSuccess(out _));
    }
}
