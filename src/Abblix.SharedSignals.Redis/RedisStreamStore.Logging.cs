// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;

namespace Abblix.SharedSignals.Redis;

partial class RedisStreamStore
{
    [LoggerMessage(
        EventId = LogEvents.Transmitter.StreamNotRead,
        Level = LogLevel.Error,
        Message = "Stream {Stream} of the Redis hash {Hash} could not be read, so events do not reach it; "
            + "the listing continued with the remaining streams")]
    private partial void LogStreamNotRead(Exception? exception, string Stream, string Hash);
}
