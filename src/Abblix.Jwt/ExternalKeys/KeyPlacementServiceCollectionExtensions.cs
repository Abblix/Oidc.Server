// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Records where a custodian's private keys live and puts the external backends on the crypto seams.
/// </summary>
internal static class KeyPlacementServiceCollectionExtensions
{
    /// <summary>
    /// Arms the startup check that a placement was chosen, and hands back the builder to choose it with.
    /// </summary>
    internal static IKeyCustodianBuilder OpenKeyPlacement(this IServiceCollection services)
    {
        // A missing placement call fails at startup, not on first use: startup validators run before the port opens.
        services.AddOptions<KeyPlacementChoice>()
            .Validate(choice => choice.ChosenPlacement is not null, KeyPlacementChoice.PlacementNotChosenMessage)
            .ValidateOnStart();

        // Armed with the custodian rather than with the call naming its keys, because a host may register the keys
        // itself and then choose the placement without naming any; with no encryption key held the check passes
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<KeyPlacementChoice>, CustodianEncryptionAlgorithmCheck>());

        return new KeyCustodianBuilder(services);
    }

    /// <summary>
    /// The half both placements share: refuse an ordering that would compose nothing, record the choice, and put
    /// the external backends on the crypto seams.
    /// </summary>
    /// <remarks>
    /// The external backends belong to the PLACEMENT rather than to the custodian, because they route a private
    /// operation out of process, which is what a placement decides. Both placements need them: the minting one
    /// signs locally but still opens each sealed key through the custodian, and that unwrap is external.
    /// </remarks>
    internal static IServiceCollection ChooseKeyPlacement(
        this IKeyCustodianBuilder builder,
        KeyPlacement placement,
        string placementCall)
    {
        var services = builder.Services;

        // Compose short-circuits on a one-member family: run before the JWT registration, the local backend would
        // take the singular resolve, surfacing only as a key nothing routes to the custodian.
        if (services.All(descriptor => descriptor.ServiceType != typeof(IDataSigner)))
            throw new InvalidOperationException(
                $"Call {placementCall} after {nameof(ServiceCollectionExtensions.AddJsonWebTokens)}, which every "
                + "registration that adds JSON Web Token services performs. It composes the external crypto "
                + "backends with their in-process peers, and none are registered yet.");

        // A placement without a custodian would pass every guard and surface on the first key operation as an
        // unresolved IKeyCustodian, naming neither this call nor the missing registration.
        var custodian = services.LastOrDefault(descriptor => descriptor.ServiceType == typeof(IKeyCustodian))
            ?? throw new InvalidOperationException(
                $"{placementCall} says where a key custodian's private keys live, but no {nameof(IKeyCustodian)} "
                + "is registered. Register one first - "
                + $"{nameof(ExternalKeysServiceCollectionExtensions.AddCustodian)} does it, as does each backend "
                + "package's own AddVaultCustodian or AddAzureCustodian.");

        // The out-of-process backends are singletons, so a shorter-lived custodian is captive: caught by
        // ValidateScopes in Development and by nothing in Production.
        if (custodian.Lifetime != ServiceLifetime.Singleton)
            throw new InvalidOperationException(
                $"{nameof(IKeyCustodian)} is registered as {custodian.Lifetime} and must be a "
                + $"{ServiceLifetime.Singleton}: the signing and decryption backends that reach it are singletons, "
                + "so a shorter lifetime would pin one scope's custodian for the life of the process.");

        // Satisfies the startup validation the custodian registration armed: the wiring is now complete.
        services.Configure<KeyPlacementChoice>(choice => choice.ChosenPlacement = placement);

        services.ComposeExternalKeyBackends();
        return services;
    }
}
