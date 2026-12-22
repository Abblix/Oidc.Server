// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen;

/// <summary>The paths of the HTTPS binding (section 10.1, table 1) and of the metadata document (section 9.2).</summary>
/// <remarks>
/// The defaults matter beyond the metadata: a caller that has not read the document forms its URLs by
/// appending these to the decision point's base address (section 10.1), so a decision point serving
/// them at the defaults is reachable with or without the document.
/// </remarks>
public static class AuthZenPaths
{
    /// <summary>The single evaluation.</summary>
    public const string Evaluation = "/access/v1/evaluation";

    /// <summary>The batch of evaluations.</summary>
    public const string Evaluations = "/access/v1/evaluations";

    /// <summary>The subject search.</summary>
    public const string SearchSubject = "/access/v1/search/subject";

    /// <summary>The resource search.</summary>
    public const string SearchResource = "/access/v1/search/resource";

    /// <summary>The action search.</summary>
    public const string SearchAction = "/access/v1/search/action";

    /// <summary>Inserted between the host and the path of the decision point identifier (section 9.2).</summary>
    public const string Metadata = "/.well-known/authzen-configuration";

    /// <summary>Where every API route of the binding lives, for a middleware that has to recognise the surface.</summary>
    public const string ApiPrefix = "/access/v1";
}
