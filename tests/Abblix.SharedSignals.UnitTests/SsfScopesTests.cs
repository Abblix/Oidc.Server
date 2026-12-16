// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// CAEP Interoperability Profile Section 2.7.3: ssf.manage includes ssf.read. One direction only, or a read-only
// receiver could delete a stream.
public class SsfScopesTests
{
    [Fact]
    public void Manage_SatisfiesRead()
        => Assert.True(SsfScopes.Satisfies([SsfScopes.Manage], SsfScopes.Read));

    [Fact]
    public void Read_DoesNotSatisfyManage()
        => Assert.False(SsfScopes.Satisfies([SsfScopes.Read], SsfScopes.Manage));

    [Theory]
    [InlineData(SsfScopes.Read)]
    [InlineData(SsfScopes.Manage)]
    public void AScope_SatisfiesItself(string scope)
        => Assert.True(SsfScopes.Satisfies([scope], scope));

    // Receivers hold tokens issued for more than this API.
    [Fact]
    public void UnrelatedScopesAlongside_DoNotInterfere()
        => Assert.True(SsfScopes.Satisfies(["openid", "profile", SsfScopes.Manage], SsfScopes.Read));

    [Theory]
    [InlineData(SsfScopes.Read)]
    [InlineData(SsfScopes.Manage)]
    public void NothingGranted_SatisfiesNothing(string required)
        => Assert.False(SsfScopes.Satisfies([], required));

    // Exact match: the profile reserves the whole ssf. prefix, so neighbouring scopes can exist.
    [Theory]
    [InlineData("ssf")]
    [InlineData("ssf.rea")]
    [InlineData("ssf.read.all")]
    [InlineData("SSF.READ")]
    public void ANeighbouringString_IsNotTheScope(string granted)
        => Assert.False(SsfScopes.Satisfies([granted], SsfScopes.Read));
}
