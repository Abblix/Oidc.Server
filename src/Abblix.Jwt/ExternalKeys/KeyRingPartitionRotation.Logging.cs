// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.Logging;

namespace Abblix.Jwt.ExternalKeys;

partial class KeyRingPartitionRotation
{
    // The ids of the keys written are the store's to log, as it logs every key written into the ring
    [LoggerMessage(
        EventId = LogEvents.KeyRing.Rotated,
        Level = LogLevel.Information,
        Message = "Rotated the key ring partition '{Partition}' off the schedule: its new keys are published at once " +
                  "and produce once the propagation window has passed.")]
    private partial void LogRotated(string partition);
}
