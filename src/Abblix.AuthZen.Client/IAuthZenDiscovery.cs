// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>The metadata of the decision point (section 9), as the client uses it.</summary>
public interface IAuthZenDiscovery
{
    /// <summary>
    /// The verified metadata, fetched again once its lifetime has passed.
    /// A failure is not kept: the next call asks again.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The client is configured with addresses, so there is no identifier to find the metadata by.
    /// </exception>
    Task<AuthZenDiscoveryOutcome> DiscoverAsync(CancellationToken cancellationToken = default);
}

/// <summary>What came of reading the metadata.</summary>
public union AuthZenDiscoveryOutcome(AuthZenMetadata, AuthZenUndiscovered);

/// <summary>The metadata could not be obtained or must not be used, so no authorization request was sent.</summary>
/// <param name="Defect">What went wrong.</param>
/// <param name="Failure">The failure behind it, where there was one.</param>
public sealed record AuthZenUndiscovered(string Defect, Exception? Failure = null);
