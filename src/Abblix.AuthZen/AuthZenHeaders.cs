// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen;

/// <summary>The headers of the HTTPS binding.</summary>
public static class AuthZenHeaders
{
    /// <summary>The request identifier (section 10.1.3): the caller chooses it, the answer repeats it.</summary>
    public const string RequestId = "X-Request-ID";

    // Printable ASCII is what a response header can carry, so the client sends nothing else and the server echoes
    // nothing else.
    internal static bool IsRequestId(string? value) => value is not null && value.All(letter => letter is >= ' ' and <= '~');
}
