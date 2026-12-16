// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.DependencyInjection;
using Abblix.SecurityEvents.Validation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Abblix.SecurityEvents.Infrastructure;

/// <summary>
/// The decorator over the composed validator that judges the composed RESULT: whichever door
/// edited the profile, a composition lacking a security-critical default either carries a
/// reasoned acknowledgement - logged, so the weakening is visible in the boot log - or fails
/// construction naming what is missing. At validation time it is a pure pass-through.
/// </summary>
/// <remarks>
/// Guarding the result rather than any editing API is what puts every editing door inside its
/// reach: the old pipeline builder watched its own doors, and the composition cursor walked past
/// them. What remains outside is wholesale replacement of the singular registration, which
/// replaces this guard along with the profile - a visible takeover, not an edit. The check runs
/// once, when the singleton is first resolved, which is the earliest moment the final
/// composition exists to inspect.
/// </remarks>
internal sealed partial class InsecureValidationGuard : ISecurityEventTokenValidator
{
    private readonly ISecurityEventTokenValidator _inner;

    public InsecureValidationGuard(
        ISecurityEventTokenValidator inner,
        IServiceProvider serviceProvider,
        ILogger<InsecureValidationGuard> logger,
        ValidationProfileIdentity profile)
    {
        _inner = inner;

        // Asked of the family itself, composed or not, under the profile's own key, which the registration supplied.
        var memberTypes = serviceProvider
            .Decompose<ISecurityEventTokenValidator>(profile.Key)
            .Select(step => step.GetType())
            .ToHashSet();

        // Declarations are keyed to a profile: a global set would demand one consumer's steps of another's profile.
        var missing = serviceProvider
            .GetKeyedServices<CriticalValidationStep>(profile.Key)
            .Select(step => step.StepType)
            .Distinct()
            .Where(critical => !memberTypes.Contains(critical))
            .ToArray();

        if (missing.Length == 0)
        {
            return;
        }

        // Each missing step needs an allowance naming it, or one departure would excuse every later critical default.
        var excused = profile.Allowances.ToDictionary(allowance => allowance.Step, allowance => allowance.Reason);

        var unexcused = missing.Where(critical => !excused.ContainsKey(critical)).ToArray();
        if (unexcused.Length > 0)
        {
            var unexcusedNames = string.Join(", ", unexcused.Select(type => type.Name));
            throw new InvalidOperationException(
                $"The validation profile '{profile.Key}' lacks security-critical steps ({unexcusedNames}) "
                + $"with no allowance naming them; call {nameof(ValidationProfile)}."
                + $"{nameof(ValidationProfile.AllowInsecureValidation)}<TStep>(reason) on the profile for "
                + "each one, so the weakening is a visible decision instead of an accident.");
        }

        foreach (var critical in missing)
        {
            LogInsecureValidationAllowance(logger, critical.Name, excused[critical]);
        }
    }

    /// <inheritdoc />
    public ValueTask<SecurityEventTokenValidationError?> ValidateAsync(
        SecurityEventTokenValidationContext context,
        CancellationToken cancellationToken)
        => _inner.ValidateAsync(context, cancellationToken);

    [LoggerMessage(
        EventId = LogEvents.Composition.InsecureProfileAllowance,
        Level = LogLevel.Warning,
        Message = "The validation profile lacks security-critical default steps ({MissingSteps}) "
            + "under an explicit allowance: {Allowance}")]
    private static partial void LogInsecureValidationAllowance(
        ILogger logger,
        string missingSteps,
        string allowance);
}
