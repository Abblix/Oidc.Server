// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Hashing;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Moq;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using System.Threading.Tasks;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class ClientSecretPostAuthenticatorTests : ClientAuthenticatorTestsBase<ClientSecretPostAuthenticator>
{
    protected override string ExpectedAuthenticationMethod => ClientAuthenticationMethods.ClientSecretPost;

    protected override ClientSecretPostAuthenticator CreateAuthenticator(
        Mock<IClientInfoProvider> clientInfoProvider,
        TimeProvider? timeProvider = null)
    {
        var logger = new Mock<ILogger<ClientSecretPostAuthenticator>>();
        var hashService = new HashService();

        return new ClientSecretPostAuthenticator(
            logger.Object,
            timeProvider ?? TimeProvider.System,
            hashService);
    }

    protected override ClientRequest PrepareValidRequest(string clientId, string clientSecret)
    {
        return new ClientRequest
        {
            ClientId = clientId,
            ClientSecret = clientSecret
        };
    }

    protected override ClientRequest PrepareMissingPrimaryCredentialRequest()
    {
        return new ClientRequest
        {
            ClientSecret = ClientSecret
        };
    }

    protected override ClientRequest PrepareWrongFormatRequest()
    {
        // The post method has no wrong format, only presence, so an empty request stands in for one
        return new ClientRequest();
    }

    protected override ClientRequest PrepareEmptyClientIdRequest()
    {
        return new ClientRequest
        {
            ClientId = string.Empty,
            ClientSecret = ClientSecret
        };
    }

    protected override ClientRequest PrepareEmptyClientSecretRequest()
    {
        return new ClientRequest
        {
            ClientId = ClientId,
            ClientSecret = string.Empty
        };
    }

    protected override ClientRequest PrepareWhitespaceClientIdRequest()
    {
        return new ClientRequest
        {
            ClientId = "   ",
            ClientSecret = ClientSecret
        };
    }

    [Fact]
    public async Task AWhitespaceSecret_IsAPresentedCredentialRefused()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var result = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = ClientId, ClientSecret = "   " }, clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.IsNotType<UnauthenticatedCallerError>(failure);
    }

    [Fact]
    public async Task ASecretWithoutAClientId_IsAPresentedCredentialRefused()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var result = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientSecret = ClientSecret }, clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.IsNotType<UnauthenticatedCallerError>(failure);
    }
}
