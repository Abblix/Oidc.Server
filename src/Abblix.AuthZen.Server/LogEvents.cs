// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Server;

/// <summary>
/// The numeric event ids for this package's structured logs, grouped by the area that emits them, so a dashboard keys
/// off the id rather than the message text. This package's window is 16000-16099; the library's packages log into one
/// process, so ids are unique across them.
/// </summary>
internal static class LogEvents
{
    /// <summary>The API endpoints. Range 16000-16099.</summary>
    internal static class Api
    {
        private const int Base = 16000;

        /// <summary>The decision point failed, so the caller was answered with a fixed 500.</summary>
        public const int DecisionPointFailed = Base + 1;
    }
}
