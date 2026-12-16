// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Jwt;
using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class ClientValidatorTests
{
    private const string ValidClientId = TestConstants.DefaultClientId;
    private const string ValidClientId2 = TestConstants.AlternativeClientId;
    private const string UnknownClientId = "unknown_client";

    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly Mock<IClientKeysProvider> _clientKeys;
    private readonly ClientValidator _validator;

    public ClientValidatorTests()
    {
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _clientKeys = new Mock<IClientKeysProvider>(MockBehavior.Strict);
        _clientKeys
            .Setup(k => k.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        // Service tokens signed with an algorithm every profile admits, so a refusal below is the client's own
        _validator = Validator(SignedWith(SigningAlgorithms.PS256));
    }

    private ClientValidator Validator(OidcOptions options)
        => new(
            new Mock<ILogger<ClientValidator>>(MockBehavior.Loose).Object,
            new ClientEncryptionKeyResolver(new ProfiledJwtIssuer(EncryptingWithRsa(), TestEncryptionAlgorithms.Every), _clientKeys.Object, TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
            Options.Create(options));

    // Performs the RSA key management algorithms, which are all a key below declares.
    private static IJsonWebTokenCreator EncryptingWithRsa()
    {
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        creator
            .Setup(c => c.EncryptedResponseAlgorithmsSupported)
            .Returns(
            [
                EncryptionAlgorithms.KeyManagement.Rsa1_5,
                EncryptionAlgorithms.KeyManagement.RsaOaep,
                EncryptionAlgorithms.KeyManagement.RsaOaep256,
            ]);
        return creator.Object;
    }

    private static OidcOptions SignedWith(string algorithm)
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = algorithm;
        options.ServiceTokens.RefreshToken.Signing.Algorithm = algorithm;
        return options;
    }

    private AuthorizationValidationContext CreateContext(string? clientId)
    {
        var request = new AuthorizationRequest
        {
            ClientId = clientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId]
        };

        return new AuthorizationValidationContext(request) { Clients = _clientInfoProvider.Object };
    }

    [Fact]
    public async Task ValidateAsync_WithValidClientId_ShouldSucceed()
    {
        var clientInfo = new ClientInfo(ValidClientId);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var context = CreateContext(ValidClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Same(clientInfo, context.ClientInfo);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, ValidClientId), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithNullClientId_ShouldReturnError()
    {
        var context = CreateContext(null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Contains("required", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownClientId_ShouldReturnError()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, UnknownClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var context = CreateContext(UnknownClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Contains("not authorized", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, UnknownClientId), Times.Once);
    }

    // An empty client_id is not null, so it is looked up like any other.
    [Fact]
    public async Task ValidateAsync_WithEmptyClientId_ShouldReturnError()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, string.Empty))
            .ReturnsAsync(ClientAbsence.Unknown);

        var context = CreateContext(string.Empty);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithVariousClientIdFormats_ShouldSucceed()
    {
        var clientInfo = new ClientInfo(ValidClientId2);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId2))
            .ReturnsAsync(clientInfo);

        var context = CreateContext(ValidClientId2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Same(clientInfo, context.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_ClientIdIsCaseSensitive_ShouldTreatDifferently()
    {
        const string uppercaseClientId = TestConstants.DefaultClientId;
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, uppercaseClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var context = CreateContext(uppercaseClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, uppercaseClientId), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPopulateClientInfo()
    {
        var clientInfo = new ClientInfo(ValidClientId)
        {
            ClientName = "Test Client",
            AllowedResponseTypes = [[ResponseTypes.Code]]
        };
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var context = CreateContext(ValidClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ValidClientId, context.ClientInfo.ClientId);
        Assert.Equal("Test Client", context.ClientInfo.ClientName);
    }

    [Fact]
    public async Task ValidateAsync_OnError_ShouldReturnErrorWithoutSettingClientInfo()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, UnknownClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var context = CreateContext(UnknownClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        // context.ClientInfo is not asserted: it throws when not set.
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeErrorCode()
    {
        var context = CreateContext(null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.NotNull(result.Error);
        Assert.NotEmpty(result.Error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeErrorDescription()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, UnknownClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var context = CreateContext(UnknownClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.NotNull(result.ErrorDescription);
        Assert.NotEmpty(result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallClientInfoProviderOnce()
    {
        var clientInfo = new ClientInfo(ValidClientId);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var context = CreateContext(ValidClientId);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _clientInfoProvider.Verify(
            p => p.FindClientAsync(TestTenant.Matched, ValidClientId),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WhenProviderReturnsNull_ShouldReturnError()
    {
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var context = CreateContext(ValidClientId);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
    }

    // FAPI 1.0 Part 2 section 8.6 allows only PS256 or ES256, and the authorization endpoint signs
    // front-channel responses with the client's configured algorithm.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false)]
    [InlineData(SigningAlgorithms.PS256, true)]
    public async Task ValidateAsync_AClientTheServerWouldSignForAgainstItsProfile_IsRefused(
        string algorithm, bool accepted)
    {
        var clientInfo = new ClientInfo(ValidClientId)
        {
            SecurityProfile = ClientSecurityProfile.Fapi1Advanced,
            IdentityTokenSignedResponseAlgorithm = algorithm,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(ValidClientId));

        Assert.Equal(accepted ? null : ErrorCodes.UnauthorizedClient, result?.Error);
    }

    // FAPI 2.0 section 5.4.1 covers JWTs the server creates, service tokens included. The startup check never
    // saw this client, held to FAPI 2.0 at a tenant held to none.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false)]
    [InlineData(SigningAlgorithms.PS256, true)]
    public async Task ValidateAsync_TheServiceTokensTheClientWouldBeIssued_AreJudgedByItsProfile(
        string serviceTokenAlgorithm, bool accepted)
    {
        var clientInfo = new ClientInfo(ValidClientId)
        {
            SecurityProfile = ClientSecurityProfile.Fapi2,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);
        var validator = Validator(SignedWith(serviceTokenAlgorithm));

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(ValidClientId));

        Assert.Equal(accepted ? null : ErrorCodes.UnauthorizedClient, result?.Error);
    }

    // FAPI 1.0 Part 2 section 8.6.1: "For JWE, both clients and authorization servers shall not use the RSA1_5
    // algorithm". A client registering no encryption algorithm is sent nothing encrypted.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, new[] { EncryptionAlgorithms.KeyManagement.Rsa1_5 }, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, new string[0], false)]
    [InlineData(
        EncryptionAlgorithms.KeyManagement.RsaOaep256,
        new[] { EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.KeyManagement.RsaOaep256 },
        true)]
    [InlineData(null, new[] { EncryptionAlgorithms.KeyManagement.Rsa1_5 }, true)]
    public async Task ValidateAsync_ARegisteredAlgorithmWithNoKeyToEncryptTo_IsRefused(
        string? registered, string[] declared, bool accepted)
    {
        var clientInfo = new ClientInfo(ValidClientId)
        {
            SecurityProfile = ClientSecurityProfile.Fapi1Advanced,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            IdentityTokenEncryptedResponseAlgorithm = registered,
        };
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);
        _clientKeys
            .Setup(k => k.GetEncryptionKeys(clientInfo))
            .Returns(declared.Select(JsonWebKey (alg) => new RsaJsonWebKey { Algorithm = alg }).ToAsyncEnumerable());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(ValidClientId));

        Assert.Equal(accepted ? null : ErrorCodes.UnauthorizedClient, result?.Error);
    }

    private static ClientInfo Registering(ClientInfo client, string setting, string algorithm) => setting switch
    {
        nameof(ClientInfo.IdentityTokenEncryptedResponseAlgorithm) => client with { IdentityTokenEncryptedResponseAlgorithm = algorithm },
        nameof(ClientInfo.UserInfoEncryptedResponseAlgorithm) => client with { UserInfoEncryptedResponseAlgorithm = algorithm },
        nameof(ClientInfo.IntrospectionEncryptedResponseAlgorithm) => client with { IntrospectionEncryptedResponseAlgorithm = algorithm },
        nameof(ClientInfo.AuthorizationEncryptedResponseAlgorithm) => client with { AuthorizationEncryptedResponseAlgorithm = algorithm },
        _ => throw new ArgumentOutOfRangeException(nameof(setting), setting, null),
    };

    [Theory]
    [InlineData(nameof(ClientInfo.IdentityTokenEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.IdentityTokenEncryptedResponseAlgorithm), true)]
    [InlineData(nameof(ClientInfo.UserInfoEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.UserInfoEncryptedResponseAlgorithm), true)]
    [InlineData(nameof(ClientInfo.IntrospectionEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.IntrospectionEncryptedResponseAlgorithm), true)]
    [InlineData(nameof(ClientInfo.AuthorizationEncryptedResponseAlgorithm), false)]
    [InlineData(nameof(ClientInfo.AuthorizationEncryptedResponseAlgorithm), true)]
    public async Task ValidateAsync_EachRegisteredEncryption_IsJudged(string setting, bool withKey)
    {
        var clientInfo = Registering(
            new ClientInfo(ValidClientId)
            {
                SecurityProfile = ClientSecurityProfile.Fapi1Advanced,
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
                AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
                UserInfoSignedResponseAlgorithm = SigningAlgorithms.PS256,
            },
            setting,
            EncryptionAlgorithms.KeyManagement.RsaOaep256);
        string[] declared = withKey
            ? [EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.KeyManagement.RsaOaep256]
            : [EncryptionAlgorithms.KeyManagement.Rsa1_5];
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);
        _clientKeys
            .Setup(k => k.GetEncryptionKeys(clientInfo))
            .Returns(declared.Select(JsonWebKey (alg) => new RsaJsonWebKey { Algorithm = alg }).ToAsyncEnumerable());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(ValidClientId));

        Assert.Equal(withKey ? null : ErrorCodes.UnauthorizedClient, result?.Error);
    }
}
