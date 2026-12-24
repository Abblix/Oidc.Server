// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class ConfidentialGrantTypesCheckTests
{
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.ClientCredentials, true)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.Password, true)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.JwtBearer, true)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.Ciba, true)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, GrantTypes.Ciba, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, GrantTypes.ClientCredentials, false)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.AuthorizationCode, false)]
    public void AConfiguredClient_IsRefusedOnlyWhenItMayUseAConfidentialGrantWithoutAuthenticating(
        string authenticationMethod, string grantType, bool refused)
    {
        var options = new OidcOptions
        {
            Clients =
            [
                new ClientInfo("client")
                {
                    TokenEndpointAuthMethod = authenticationMethod,
                    AllowedGrantTypes = [GrantTypes.AuthorizationCode, grantType],
                },
            ],
        };

        Assert.Equal(refused, new ConfidentialGrantTypesCheck().Validate(null, options).Failed);
    }
}
