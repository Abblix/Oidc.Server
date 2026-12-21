// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// Enough for a key to be chosen, never to sign with
public static class TestKeyMaterial
{
    // 2048 bits is the smallest modulus RFC 7518 sections 3.3 and 3.5 let an RSA key sign with
    public static byte[] Rsa2048Modulus { get; } = [0x80, .. Enumerable.Repeat((byte)0x01, 255)];
}
