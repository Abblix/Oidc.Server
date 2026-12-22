// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

internal static class MetadataAddress
{
    /// <summary>Section 9.2: the well-known string goes between the host and the path of the identifier.</summary>
    public static Uri Of(string identifier)
    {
        var parsed = new Uri(identifier);
        var path = parsed.AbsolutePath == "/" ? string.Empty : parsed.AbsolutePath;

        return new Uri(parsed.GetLeftPart(UriPartial.Authority) + AuthZenPaths.Metadata + path);
    }
}
