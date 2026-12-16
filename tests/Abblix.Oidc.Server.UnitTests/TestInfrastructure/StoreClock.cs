// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Microsoft.Extensions.Internal;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// The cache must age entries on the clock the test advances, or no lifetime passed to the store is ever exercised
internal sealed class StoreClock(TimeProvider time) : ISystemClock
{
    public DateTimeOffset UtcNow => time.GetUtcNow();
}
