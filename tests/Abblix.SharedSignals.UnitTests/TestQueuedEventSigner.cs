// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Transmitter;

namespace Abblix.SharedSignals.UnitTests;

// For tests about what is sent: the token is "signed.{jti}", and an item queued already compact is sent as is.
internal static class TestQueuedEventSigner
{
    public static QueuedEventSigner Create(TimeProvider? clock = null)
        => new(new NamingSigner(), new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" }), clock);
}
