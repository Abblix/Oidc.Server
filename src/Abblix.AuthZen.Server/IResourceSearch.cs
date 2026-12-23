// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0


namespace Abblix.AuthZen.Server;

/// <summary>
/// The Resource Search API (section 8.5), which a host opts into. Without a registered implementation the route is not
/// mapped and the metadata omits it.
/// </summary>
public interface IResourceSearch
{
    /// <summary>
    /// Refuses a search this decision point will not consider before any resource is read; admits it with
    /// <see langword="null"/>.
    /// </summary>
    ValueTask<PdpRefusal?> ScreenAsync(ResourceSearchQuestion question, CancellationToken cancellationToken);

    /// <summary>Every resource of the type on which the subject may perform the action; the library pages it.</summary>
    Task<ResourceSearchAnswer> SearchAsync(ResourceSearchQuestion question, CancellationToken cancellationToken);
}
