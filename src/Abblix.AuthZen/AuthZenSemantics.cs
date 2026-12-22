// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen;

/// <summary>The three ways a batch may be run (section 7.1.2.1).</summary>
public static class AuthZenSemantics
{
    /// <summary>Evaluate every request of the batch and answer every one; the default.</summary>
    public const string ExecuteAll = "execute_all";

    /// <summary>Stop the batch at the first refusal, like <c>&amp;&amp;</c>.</summary>
    public const string DenyOnFirstDeny = "deny_on_first_deny";

    /// <summary>Stop the batch at the first grant, like <c>||</c>.</summary>
    public const string PermitOnFirstPermit = "permit_on_first_permit";
}
