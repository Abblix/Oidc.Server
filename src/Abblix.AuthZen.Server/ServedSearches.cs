// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0


using Microsoft.Extensions.DependencyInjection;

namespace Abblix.AuthZen.Server;

/// <summary>
/// The searches the host registered, and so the ones mapped and named in the metadata: their absence is the signal that a
/// decision point does not serve them (section 9.1.1).
/// </summary>
internal sealed class ServedSearches(IServiceProviderIsService registered)
{
    public bool Subjects { get; } = registered.IsService(typeof(ISubjectSearch));

    public bool Resources { get; } = registered.IsService(typeof(IResourceSearch));

    public bool Actions { get; } = registered.IsService(typeof(IActionSearch));
}
