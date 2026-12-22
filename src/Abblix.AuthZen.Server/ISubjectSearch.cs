// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Server;

/// <summary>
/// The Subject Search API (section 8.4), which a host opts into: it discloses who holds access, not only whether
/// one named subject does. Without a registered implementation the route is not mapped and the metadata omits it.
/// </summary>
public interface ISubjectSearch
{
    /// <summary>
    /// Refuses a caller who may not list subjects, or a search this decision point will not consider, before
    /// any subject is read; admits it with <see langword="null"/>.
    /// </summary>
    ValueTask<PdpRefusal?> ScreenAsync(SubjectSearchQuestion question, CancellationToken cancellationToken);

    /// <summary>Every subject of the type that may perform the action on the resource; the library pages it.</summary>
    Task<SubjectSearchAnswer> SearchAsync(SubjectSearchQuestion question, CancellationToken cancellationToken);
}
