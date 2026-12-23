// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.Logging;

namespace Abblix.AuthZen.Server;

internal static partial class ApiAnswer
{
    [LoggerMessage(
        EventId = LogEvents.Api.DecisionPointFailed,
        Level = LogLevel.Error,
        Message = "The AuthZEN decision point failed to answer a request.")]
    private static partial void LogFailure(ILogger logger, Exception exception);
}
