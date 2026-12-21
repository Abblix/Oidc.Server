// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Runtime.CompilerServices;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.SecurityEvents;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Validation;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Receiver.SecurityEvent;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// ISecurityCriticalValidator promises a marked step never leaves the profile without an allowance on record,
// and this package contributes marked steps from outside the package that guards them.
public class CriticalStepDeclarationTests
{
    private static IServiceCollection Receiver()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ISecurityEventTokenSigner, FakeSigner>();
        services.AddSingleton<IIssuerKeyResolver, EmptyKeyResolver>();

        return services
            .AddSecurityEvents()
            .AddSharedSignalsReceiver(new SharedSignalsValidationOptions());
    }

    // The receiver validates under its own named profile, so resolve, removal and census address that one.
    private static ISecurityEventTokenValidator Resolve(IServiceCollection services)
    {
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredKeyedService<ISecurityEventTokenValidator>(
            ValidationProfileKeys.SecurityEvent);
    }

    private static void RemoveStep(IServiceCollection services, Type stepType)
    {
        var family = services.DecomposeKeyed<ISecurityEventTokenValidator>(
            ValidationProfileKeys.SecurityEvent);
        family.RemoveAt(family.ToList().FindIndex(
            member => member.ResolveImplementationType() == stepType));
    }

    // Red means a marked step can be removed silently: declare it with AddCriticalValidationStep beside its
    // registration rather than removing the marker.
    [Fact]
    public void NoStepCarryingTheMarkerCanLeaveTheProfileQuietly()
    {
        var criticalSteps = ResolvedCriticalSteps();

        // The two this package contributes are the reason the test exists; naming them keeps an empty set from
        // passing as an all-clear.
        Assert.Contains(typeof(ForbidSubStep), criticalSteps);
        Assert.Contains(typeof(StreamIssuerStep), criticalSteps);

        foreach (var step in criticalSteps)
        {
            var services = Receiver();
            RemoveStep(services, step);

            var exception = Assert.Throws<InvalidOperationException>(() => Resolve(services));
            Assert.Contains(step.Name, exception.Message);
        }
    }

    private static Type[] ResolvedCriticalSteps()
    {
        var services = Receiver();
        using var provider = services.BuildServiceProvider();

        return provider
            .Decompose<ISecurityEventTokenValidator>(ValidationProfileKeys.SecurityEvent)
            .Select(step => step.GetType())
            .Where(type => typeof(ISecurityCriticalValidator).IsAssignableFrom(type))
            .ToArray();
    }

    private sealed class FakeSigner : ISecurityEventTokenSigner
    {
        public Task<string> SignAsync(SecurityEventToken token, CancellationToken cancellationToken = default)
            => Task.FromResult($"signed.{token.JwtId}");
    }

    private sealed class EmptyKeyResolver : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer,
            string? keyId = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }
}
