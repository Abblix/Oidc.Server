// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RequireIssuer and RequireAudience ask whether a claim is present; ValidateIssuer and ValidateAudience
// judge its value, and either may be set without the other.
public class PresenceAndValidityFlagTests
{
    private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly IServiceProvider ServiceProvider = new ServiceCollection()
        .AddSingleton(TimeProvider.System)
        .AddLogging()
        .AddJsonWebTokens()
        .BuildServiceProvider();

    private static async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
        ValidationOptions options,
        bool withIssuer = true,
        bool withAudience = true,
        ValidationParameters.ValidateIssuersDelegate? validateIssuer = null,
        ValidationParameters.ValidateAudienceDelegate? validateAudience = null)
    {
        var token = new JsonWebToken { Header = { Algorithm = SigningAlgorithms.RS256 } };
        if (withIssuer)
            token.Payload.Issuer = "https://auth.example.com";
        if (withAudience)
            token.Payload.Audiences = ["the-client"];

        var jwt = await ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, SigningKey);

        return await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(
            jwt,
            new ValidationParameters
            {
                TokenTypes = TokenTypePolicy.CheckedByCaller,
                Options = options,
                ValidateIssuer = validateIssuer,
                ValidateAudience = validateAudience,
                ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
            });
    }

    [Fact]
    public async Task RequiringThePresenceOfAnIssuerWithoutJudgingItAcceptsATokenThatHasOne()
    {
        var result = await ValidateAsync(
            ValidationOptions.RequireIssuer | ValidationOptions.RequireValidSignedTokens);

        Assert.False(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task RequiringThePresenceOfAnIssuerRefusesATokenWithoutOne()
    {
        var result = await ValidateAsync(
            ValidationOptions.RequireIssuer | ValidationOptions.RequireValidSignedTokens,
            withIssuer: false);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("Missing issuer", error.ErrorDescription);
    }

    // A missing delegate is a misconfiguration, but throwing would hand whoever sent the token a 500 of their
    // choosing, so it is a typed refusal.
    [Fact]
    public async Task AskingForTheIssuerToBeJudgedWithNothingToJudgeItWithIsAFailureNotAThrow()
    {
        var result = await ValidateAsync(
            ValidationOptions.RequireValidIssuer | ValidationOptions.RequireValidSignedTokens);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("No issuer validator configured", error.ErrorDescription);
    }

    [Fact]
    public async Task TheIssuerDelegateIsCalledWhenTheValidityFlagIsSet()
    {
        var asked = false;

        var result = await ValidateAsync(
            ValidationOptions.RequireValidIssuer | ValidationOptions.RequireValidSignedTokens,
            validateIssuer: _ =>
            {
                asked = true;
                return Task.FromResult(false);
            });

        Assert.True(asked);
        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("Invalid issuer", error.ErrorDescription);
    }

    [Fact]
    public async Task TheIssuerDelegateIsNotCalledWhenOnlyPresenceIsRequired()
    {
        var asked = false;

        var result = await ValidateAsync(
            ValidationOptions.RequireIssuer | ValidationOptions.RequireValidSignedTokens,
            validateIssuer: _ =>
            {
                asked = true;
                return Task.FromResult(false);
            });

        Assert.False(asked);
        Assert.False(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task TheAudienceFlagsSplitThePresenceFromTheJudgement()
    {
        var accepted = await ValidateAsync(
            ValidationOptions.RequireAudience | ValidationOptions.RequireValidSignedTokens);
        Assert.False(accepted.TryGetFailure(out _));

        var missing = await ValidateAsync(
            ValidationOptions.RequireAudience | ValidationOptions.RequireValidSignedTokens,
            withAudience: false);
        Assert.True(missing.TryGetFailure(out var error));
        Assert.Contains("Missing audience", error.ErrorDescription);

        var unjudgeable = await ValidateAsync(
            ValidationOptions.RequireValidAudience | ValidationOptions.RequireValidSignedTokens);
        Assert.True(unjudgeable.TryGetFailure(out var second));
        Assert.Contains("No audience validator configured", second.ErrorDescription);
    }
}
