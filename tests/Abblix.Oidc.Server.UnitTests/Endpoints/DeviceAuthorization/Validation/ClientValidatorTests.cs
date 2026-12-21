// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Validation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DeviceAuthorization.Validation;

// RFC 8628 section 3.1 gives the device grant to a client that may use it, and a pairwise client is given an end user's
// identifier only through a URI or a key within its sector
public class ClientValidatorTests
{
    private readonly Mock<IClientAuthenticator> _clientAuthenticator = new(MockBehavior.Strict);

    private static readonly ClientRequest Presented = new() { ClientId = "device-client" };

    private static ClientInfo DeviceClient() => new("device-client")
    {
        AllowedGrantTypes = [GrantTypes.DeviceAuthorization],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
    };

    private async Task<OidcError?> ValidateAsync(ClientInfo authenticated)
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, Presented, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(authenticated);

        var context = new DeviceAuthorizationValidationContext(new DeviceAuthorizationRequest(), Presented);
        var validator = new ClientValidator(_clientAuthenticator.Object, Mock.Of<IClientInfoProvider>());

        var error = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        if (error is null)
            Assert.Same(authenticated, context.ClientInfo);

        return error;
    }

    [Fact]
    public async Task APublicClientMayUseTheGrant() => Assert.Null(await ValidateAsync(DeviceClient()));

    [Theory]
    [InlineData("https://client.example.com/cb", "client.example.com", ClientAuthenticationMethods.ClientSecretBasic, null)]
    [InlineData(null, "client.example.com", ClientAuthenticationMethods.PrivateKeyJwt, "https://elsewhere.example.net/keys")]
    [InlineData(null, "client.example.com", ClientAuthenticationMethods.PrivateKeyJwt, null)]
    public async Task APairwiseClientWithNoProofOfItsSector_IsUnauthorized_BeforeAnyCodeIsIssued(
        string? redirectUri, string sector, string method, string? jwksUri)
    {
        var error = await ValidateAsync(DeviceClient() with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = sector,
            RedirectUris = redirectUri is null ? [] : [new Uri(redirectUri)],
            TokenEndpointAuthMethod = method,
            JwksUri = jwksUri is null ? null : new Uri(jwksUri),
        });

        Assert.Equal(ErrorCodes.UnauthorizedClient, error?.Error);
    }

    [Theory]
    [InlineData("https://client.example.com/keys", ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData("https://client.example.com/keys", ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    public async Task APairwiseClientPublishingItsKeysWithinItsSector_MayUseTheGrant(string jwksUri, string method)
        => Assert.Null(await ValidateAsync(DeviceClient() with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "client.example.com",
            TokenEndpointAuthMethod = method,
            JwksUri = new Uri(jwksUri),
        }));

    // A client whose sector is its own id shares it with nobody
    [Fact]
    public async Task APairwiseClientWithNoSectorButItsOwnId_MayUseTheGrant()
        => Assert.Null(await ValidateAsync(DeviceClient() with { SubjectType = SubjectTypes.Pairwise }));
}
