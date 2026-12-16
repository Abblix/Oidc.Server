// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.E2E.Tests;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Xunit;

// Test classes share these hosts in parallel, and LicenseChecker state is static:
// a client_limit in the test license would count clients across all of them.
[assembly: AssemblyFixture(typeof(TestFactory))]
// A separate host with RFC 9449 section 8 nonces, so its options
// do not send the default-flow tests into the nonce loop.
[assembly: AssemblyFixture(typeof(NonceEnabledTestFactory))]
