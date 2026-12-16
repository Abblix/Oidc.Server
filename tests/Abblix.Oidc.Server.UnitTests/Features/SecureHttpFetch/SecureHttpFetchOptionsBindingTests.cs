// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class SecureHttpFetchOptionsBindingTests
{
    private static SecureHttpFetchOptions Bind(Dictionary<string, string?> values)
        => new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build()
            .GetSection("SecureHttpFetch")
            .Get<SecureHttpFetchOptions>()!;

    // The binder appends to a list the property already holds, so a default there would keep HTTPS allowed.
    [Fact]
    public void Bind_SchemeList_ReplacesRatherThanExtends()
    {
        var options = Bind(new Dictionary<string, string?>
        {
            ["SecureHttpFetch:AllowedSchemes:0"] = Uri.UriSchemeHttp,
        });

        Assert.NotNull(options.AllowedSchemes);
        Assert.Equal([Uri.UriSchemeHttp], options.AllowedSchemes);
        Assert.Equal([Uri.UriSchemeHttp], options.EffectiveAllowedSchemes);
    }

    [Fact]
    public void Bind_WithoutSchemes_KeepsTheHttpsDefault()
    {
        var options = Bind(new Dictionary<string, string?>
        {
            ["SecureHttpFetch:BlockPrivateNetworks"] = "true",
        });

        Assert.Null(options.AllowedSchemes);
        Assert.Equal([Uri.UriSchemeHttps], options.EffectiveAllowedSchemes);
    }

    // Null has no spelling in configuration, so an empty value is how a file lifts the restriction.
    [Fact]
    public void Bind_ExplicitlyEmptySchemes_LiftTheRestriction()
    {
        var options = Bind(new Dictionary<string, string?>
        {
            ["SecureHttpFetch:AllowedSchemes"] = "",
        });

        Assert.NotNull(options.AllowedSchemes);
        Assert.Empty(options.AllowedSchemes);
        Assert.Empty(options.EffectiveAllowedSchemes);
    }

    [Fact]
    public void ConstructedInCode_FollowsTheSameContract()
    {
        Assert.Equal([Uri.UriSchemeHttps], new SecureHttpFetchOptions().EffectiveAllowedSchemes);
        Assert.Empty(new SecureHttpFetchOptions { AllowedSchemes = [] }.EffectiveAllowedSchemes);
        Assert.Equal(
            [Uri.UriSchemeHttp],
            new SecureHttpFetchOptions { AllowedSchemes = [Uri.UriSchemeHttp] }.EffectiveAllowedSchemes);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validator_ReportsLiftedRestriction_OnlyWhenTheListIsEmpty(bool lifted)
    {
        var logger = new CapturingLogger<SecureUriValidator>();
        var options = new SecureHttpFetchOptions { AllowedSchemes = lifted ? [] : null };

        _ = new SecureUriValidator(Microsoft.Extensions.Options.Options.Create(options), logger);

        if (lifted)
        {
            var (level, eventId) = Assert.Single(logger.Entries);
            Assert.Equal(LogLevel.Warning, level);
            Assert.Equal(LogEvents.HttpFetch.SecureUriValidator.SchemeRestrictionLifted, eventId.Id);
        }
        else
        {
            Assert.Empty(logger.Entries);
        }
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, EventId EventId)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, eventId));
    }
}
