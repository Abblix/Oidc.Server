// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Hashing;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class ClientSecretBasicAuthenticatorTests : ClientAuthenticatorTestsBase<ClientSecretBasicAuthenticator>
{
    protected override string ExpectedAuthenticationMethod => ClientAuthenticationMethods.ClientSecretBasic;

    protected override ClientSecretBasicAuthenticator CreateAuthenticator(
        Mock<IClientInfoProvider> clientInfoProvider,
        TimeProvider? timeProvider = null)
    {
        var logger = new Mock<ILogger<ClientSecretBasicAuthenticator>>();
        var hashService = new HashService();

        return new ClientSecretBasicAuthenticator(
            logger.Object,
            timeProvider ?? TimeProvider.System,
            hashService);
    }

    protected override ClientRequest PrepareValidRequest(string clientId, string clientSecret)
    {
        // RFC 6749 section 2.3.1: each half is form-urlencoded before the two are joined
        var credentials = $"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(clientSecret)}";
        var base64Credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));

        return new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic, base64Credentials).ToString()]
        };
    }

    // RFC 9110 section 11.1: the authentication scheme is a case-insensitive token
    [Fact]
    public async Task ValidAuthentication_UnderTheSchemeInAnotherCase_ShouldAuthenticate()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(CreateClientInfo(ClientSecret));
        var valid = PrepareValidRequest(ClientId, ClientSecret);
        var request = valid with
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(
                TokenTypes.Basic.ToLowerInvariant(),
                valid.AuthorizationHeader!.Parameter).ToString()],
        };

        var result = await CreateAuthenticator(clientInfoProvider).TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);
    }

    protected override ClientRequest PrepareMissingPrimaryCredentialRequest()
    {
        return new ClientRequest();
    }

    // Credentials that are not base64 are the client's malformed request, not a server fault, so nothing throws
    [Fact]
    public async Task CredentialsThatAreNotBase64_AreNotAuthenticated()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var request = new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic, "not*base64!").ToString()],
        };

        var result = await CreateAuthenticator(clientInfoProvider).TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    protected override ClientRequest PrepareWrongFormatRequest()
    {
        var credentials = $"{ClientId}:{ClientSecret}";
        var base64Credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));

        return new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Bearer, base64Credentials).ToString()]
        };
    }

    protected override ClientRequest PrepareEmptyClientIdRequest()
    {
        var credentials = $":{ClientSecret}";
        var base64Credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));

        return new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic, base64Credentials).ToString()]
        };
    }

    protected override ClientRequest PrepareEmptyClientSecretRequest()
    {
        var credentials = $"{ClientId}:";
        var base64Credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));

        return new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic, base64Credentials).ToString()]
        };
    }

    protected override ClientRequest PrepareWhitespaceClientIdRequest()
    {
        var credentials = $"   :{ClientSecret}";
        var base64Credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));

        return new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic, base64Credentials).ToString()]
        };
    }

    [Fact]
    public async Task MissingCredentialsParameter_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);
        var request = new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic).ToString()]
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task CredentialsWithoutColon_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var credentials = $"{ClientId}{ClientSecret}";
        var base64Credentials = Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials));

        var request = new ClientRequest
        {
            AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Basic, base64Credentials).ToString()]
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    // Another scheme or an unparsable header is still an attempt to authenticate through the header, which
    // RFC 6749 section 5.2 answers with 401: a credential presented and refused
    [Theory]
    [InlineData("Bearer abc")]
    [InlineData("Basic ,")]
    public async Task AnAuthorizationHeaderThisMethodCannotRead_IsAPresentedCredentialRefused(string line)
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var result = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { AuthorizationHeaderLines = [line] }, clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.IsNotType<UnauthenticatedCallerError>(failure);
        Assert.Equal(ErrorCodes.InvalidClient, failure.Error);
    }
}
