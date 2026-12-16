// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Utils.UnitTests;

// Every member is asserted on both arms: one wrong on the failure arm reads as covered from a success call, and it
// runs only when something has already gone wrong.
public class ResultTests
{
    private static Result<int, string> Ok(int value = 42) => (Result<int, string>)(value);
    private static Result<int, string> No(string error = "refused") => (Result<int, string>)(error);

    [Fact]
    public void SuccessAndFailureAreTellable()
    {
        Assert.True(Ok().TryGetSuccess(out var value));
        Assert.Equal(42, value);
        Assert.False(Ok().TryGetFailure(out _));

        Assert.True(No().TryGetFailure(out var error));
        Assert.Equal("refused", error);
        Assert.False(No().TryGetSuccess(out _));
    }

    // The implicit conversions are what let a method body return either a value or an error.
    [Fact]
    public void AValueOrAnErrorConvertsOnItsOwn()
    {
        Result<int, string> fromValue = 7;
        Result<int, string> fromError = "denied";

        Assert.True(fromValue.TryGetSuccess(out var value));
        Assert.Equal(7, value);
        Assert.True(fromError.TryGetFailure(out var error));
        Assert.Equal("denied", error);
    }

    // Reading the absent arm is a programming mistake: a default would travel on as if it meant something.
    [Fact]
    public void ReadingTheOtherArmThrows()
    {
        Assert.Equal(42, Ok().GetSuccess());
        Assert.Throws<InvalidOperationException>(() => Ok().GetFailure());

        Assert.Equal("refused", No().GetFailure());
        Assert.Throws<InvalidOperationException>(() => No().GetSuccess());
    }

    [Fact]
    public void TheExplicitConversionIsTheSuccessValue()
    {
        Assert.Equal(42, (int)Ok());
        Assert.Throws<InvalidOperationException>(() => (int)No());
    }

    [Fact]
    public void MatchPicksTheArmThatIsThere()
    {
        Assert.Equal("ok:42", Ok().Match(value => $"ok:{value}", error => $"no:{error}"));
        Assert.Equal("no:refused", No().Match(value => $"ok:{value}", error => $"no:{error}"));
    }

    [Fact]
    public async Task MatchAsyncPicksTheArmThatIsThere_WithASynchronousFailureArm()
    {
        Assert.Equal(
            "ok:42",
            await Ok().MatchAsync(value => Task.FromResult($"ok:{value}"), error => $"no:{error}"));

        Assert.Equal(
            "no:refused",
            await No().MatchAsync(value => Task.FromResult($"ok:{value}"), error => $"no:{error}"));
    }

    [Fact]
    public async Task MatchAsyncPicksTheArmThatIsThere_WithBothArmsAsynchronous()
    {
        Assert.Equal(
            "ok:42",
            await Ok().MatchAsync(
                value => Task.FromResult($"ok:{value}"), error => Task.FromResult($"no:{error}")));

        Assert.Equal(
            "no:refused",
            await No().MatchAsync(
                value => Task.FromResult($"ok:{value}"), error => Task.FromResult($"no:{error}")));
    }

    [Fact]
    public void MappingOneArmLeavesTheOther()
    {
        Assert.Equal(84, Ok().MapSuccess(value => value * 2).GetSuccess());
        Assert.Equal("refused", No().MapSuccess(value => value * 2).GetFailure());

        Assert.Equal("REFUSED", No().MapFailure(error => error.ToUpperInvariant()).GetFailure());
        Assert.Equal(42, Ok().MapFailure(error => error.ToUpperInvariant()).GetSuccess());
    }

    [Fact]
    public async Task MappingOneArmLeavesTheOther_Asynchronously()
    {
        Assert.Equal(84, (await Ok().MapSuccessAsync(value => Task.FromResult(value * 2))).GetSuccess());
        Assert.Equal(
            "refused", (await No().MapSuccessAsync(value => Task.FromResult(value * 2))).GetFailure());

        Assert.Equal(
            "REFUSED",
            (await No().MapFailureAsync(error => Task.FromResult(error.ToUpperInvariant()))).GetFailure());
        Assert.Equal(
            42, (await Ok().MapFailureAsync(error => Task.FromResult(error.ToUpperInvariant()))).GetSuccess());
    }

    [Fact]
    public void MapTransformsWhicheverArmIsThere()
    {
        var mappedSuccess = Ok().Map(value => value.ToString(), error => error.Length);
        Assert.Equal("42", mappedSuccess.GetSuccess());

        var mappedFailure = No().Map(value => value.ToString(), error => error.Length);
        Assert.Equal("refused".Length, mappedFailure.GetFailure());
    }

    [Fact]
    public void BindContinuesOnSuccessAndStopsOnFailure()
    {
        Assert.Equal(
            42L, Ok().Bind(value => (Result<long, string>)(value)).GetSuccess());

        Assert.Equal(
            "refused", No().Bind(value => (Result<long, string>)(value)).GetFailure());

        Assert.Equal("second step said no", Ok().Bind(_ => (Result<long, string>)("second step said no"))
            .GetFailure());
    }

    [Fact]
    public void BindingAnActionRunsItOnlyOnSuccess()
    {
        var ran = 0;

        Assert.Equal(42, Ok().Bind(_ => ran++).GetSuccess());
        Assert.Equal(1, ran);

        Assert.Equal("refused", No().Bind(_ => ran++).GetFailure());
        Assert.Equal(1, ran);
    }

    [Fact]
    public async Task BindingAsynchronouslyContinuesOnSuccessAndStopsOnFailure()
    {
        Assert.Equal(
            42L,
            (await Ok().BindAsync(value => Task.FromResult((Result<long, string>)(value))))
            .GetSuccess());

        Assert.Equal(
            "refused",
            (await No().BindAsync(value => Task.FromResult((Result<long, string>)(value))))
            .GetFailure());
    }

    [Fact]
    public async Task BindingAnAsynchronousActionRunsItOnlyOnSuccess()
    {
        var ran = 0;

        Assert.Equal(42, (await Ok().BindAsync(_ => { ran++; return Task.CompletedTask; })).GetSuccess());
        Assert.Equal(1, ran);

        Assert.Equal("refused", (await No().BindAsync(_ => { ran++; return Task.CompletedTask; })).GetFailure());
        Assert.Equal(1, ran);
    }

    [Fact]
    public void EnsureRefusesOnlyWhatItIsGiven()
    {
        Assert.Equal(42, Ok().Ensure(value => value > 0, "not positive").GetSuccess());
        Assert.Equal("not positive", Ok().Ensure(value => value < 0, "not positive").GetFailure());

        // The first refusal is the one that happened; the predicate never sees a value to judge.
        Assert.Equal("refused", No().Ensure(value => value < 0, "not positive").GetFailure());
    }

    [Fact]
    public void DeconstructionYieldsTheArmThatIsThere()
    {
        var (successValue, successError) = Ok();
        Assert.Equal(42, successValue);
        Assert.Null(successError);

        var (failureValue, failureError) = No();
        Assert.Equal(default, failureValue);
        Assert.Equal("refused", failureError);
    }

    [Fact]
    public void ToStringSpeaksForWhicheverArmIsThere()
    {
        Assert.Equal("42", Ok().ToString());
        Assert.Equal("refused", No().ToString());
    }

    // A result carrying neither arm arrives only by accident: an uninitialised field, a loose mock returning
    // default, or GetValueOrDefault on a nullable result.
    [Fact]
    public void TheValueCarryingNeitherArmIsRefusedRatherThanAnswered()
    {
        var neither = default(Result<int, string>);

        // The getters name the state they met, not the arm asked for. Asserted by what the message must SAY, since a
        // pair of "does not contain" passes for an empty message too.
        var onSuccess = Assert.Throws<InvalidOperationException>(() => neither.GetSuccess());
        var onFailure = Assert.Throws<InvalidOperationException>(() => neither.GetFailure());
        Assert.Equal(onSuccess.Message, onFailure.Message);
        Assert.StartsWith(
            "The result carries neither a success nor a failure.", onSuccess.Message, StringComparison.Ordinal);

        Assert.Throws<InvalidOperationException>(() => (int)neither);
        Assert.Throws<InvalidOperationException>(
            () => neither.Match(value => $"ok:{value}", error => $"no:{error}"));
        Assert.Throws<InvalidOperationException>(() => neither.MapSuccess(value => value + 1));
        Assert.Throws<InvalidOperationException>(() => neither.MapFailure(error => error.Length));
        Assert.Throws<InvalidOperationException>(
            () => neither.Bind(value => (Result<long, string>)(value)));
        Assert.Throws<InvalidOperationException>(() => neither.Ensure(value => value > 0, "refused"));

        // The pair that answers a question rather than producing a value says no to both, which is the
        // only answer that is true of a value carrying neither arm.
        Assert.False(neither.TryGetSuccess(out _));
        Assert.False(neither.TryGetFailure(out _));

        var (value, error) = neither;
        Assert.Equal(0, value);
        Assert.Null(error);

        Assert.Equal("a result carrying neither case", neither.ToString());
    }

    // A union stores its content as an object and a type pattern does not match null, so a case built from null
    // cannot be told from the default.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ACaseBuiltFromNullIsTheValueCarryingNeitherArm(bool asSuccess)
    {
        var fromNull = asSuccess
            ? (Result<string, string[]>)(string)null!
            : (Result<string, string[]>)(string[])null!;

        Assert.False(fromNull.TryGetSuccess(out _));
        Assert.False(fromNull.TryGetFailure(out _));

        var thrown = Assert.Throws<InvalidOperationException>(() => fromNull.GetSuccess());
        Assert.StartsWith(
            "The result carries neither a success nor a failure.", thrown.Message, StringComparison.Ordinal);
    }
}
