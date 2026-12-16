// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientInformation;

public class ClientTypeTests
{
    [Fact]
    public void None_YieldsPublic()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };

        Assert.Equal(ClientType.Public, client.ClientType);
    }

    [Theory]
    // The built-in methods, each carrying a secret, a signed assertion or a certificate.
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    // A method a host adds through its own authenticator.
    [InlineData("urn:example:hardware-token")]
    // The comparison is ordinal, so a case variant of "none" is a different method, not the same one.
    [InlineData("NONE")]
    // A value that states no method at all is unrecognised, and unrecognised is confidential.
    [InlineData("")]
    public void AnythingOtherThanNone_YieldsConfidential(string authenticationMethod)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = authenticationMethod,
        };

        Assert.Equal(ClientType.Confidential, client.ClientType);
    }

    [Fact]
    public void ClientStatingNoMethod_IsConfidential()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId);

        Assert.Equal(ClientType.Confidential, client.ClientType);
    }
}
