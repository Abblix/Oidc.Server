// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using Abblix.Jwt;
using Moq;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// TokenTypePolicy compares its list of types by reference, so a policy built in a test never equals the site's
public static class TokenTypesArg
{
    public static TokenTypePolicy Is(TokenTypePolicy expected) => Match.Create<TokenTypePolicy>(
        actual => actual.Rule == expected.Rule && actual.Types.SequenceEqual(expected.Types));
}
