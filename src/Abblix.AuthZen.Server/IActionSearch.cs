// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0


namespace Abblix.AuthZen.Server;

/// <summary>
/// The Action Search API (section 8.6), which a host opts into. Without a registered implementation the route is not
/// mapped and the metadata omits it.
/// </summary>
public interface IActionSearch
{
    /// <summary>
    /// Refuses a search this decision point will not consider before any action is read; admits it with
    /// <see langword="null"/>.
    /// </summary>
    ValueTask<PdpRefusal?> ScreenAsync(ActionSearchQuestion question, CancellationToken cancellationToken);

    /// <summary>Every action the subject may perform on the resource; the library pages it.</summary>
    Task<ActionSearchAnswer> SearchAsync(ActionSearchQuestion question, CancellationToken cancellationToken);
}
