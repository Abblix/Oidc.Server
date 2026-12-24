// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Unit tests for <see cref="EncryptedResponseAlgorithmsValidator"/> verifying that the JWE algorithms a client
/// registers for encrypted ID tokens, UserInfo responses, request objects and JARM authorization responses are
/// checked against the server's supported key-management (<c>alg</c>) and content-encryption (<c>enc</c>) sets, and
/// that the client will have a key each JWT sent to it can be encrypted to.
/// </summary>
public class EncryptedResponseAlgorithmsValidatorTests
{
    private const string SupportedAlg = EncryptionAlgorithms.KeyManagement.RsaOaep256;
    private const string SupportedEnc = EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256;

    private static readonly Uri JwksUri = new("https://client.example.com/jwks");

    private readonly Mock<IJsonWebTokenValidator> _jwtValidator = new(MockBehavior.Strict);
    private readonly EncryptedResponseAlgorithmsValidator _validator;

    public EncryptedResponseAlgorithmsValidatorTests()
    {
        _jwtValidator.Setup(v => v.EncryptionAlgorithmsSupported).Returns(
        [
            SupportedAlg,
            EncryptionAlgorithms.KeyManagement.Aes128KW,
            EncryptionAlgorithms.KeyManagement.Dir,
            EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW,
        ]);
        _jwtValidator.Setup(v => v.EncryptionMethodsSupported).Returns([SupportedEnc]);
        _validator = new EncryptedResponseAlgorithmsValidator(
            _jwtValidator.Object, TestEncryptionAlgorithms.Every, TimeProvider.System);
    }

    private static ClientRegistrationValidationContext CreateContext(ClientRegistrationRequest request)
        => new(request);

    private static ClientRegistrationRequest Request()
        => new() { RedirectUris = [TestConstants.DefaultRedirectUri], JwksUri = JwksUri };

    [Fact]
    public async Task ValidateAsync_WithNoAlgorithms_ShouldReturnNull()
    {
        var result = await _validator.ValidateAsync(CreateContext(Request()));
        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedAlgorithmsForEveryField_ShouldReturnNull()
    {
        var request = Request() with
        {
            IdTokenEncryptedResponseAlg = SupportedAlg,
            IdTokenEncryptedResponseEnc = SupportedEnc,
            UserInfoEncryptedResponseAlg = SupportedAlg,
            UserInfoEncryptedResponseEnc = SupportedEnc,
            IntrospectionEncryptedResponseAlg = SupportedAlg,
            IntrospectionEncryptedResponseEnc = SupportedEnc,
            RequestObjectEncryptionAlg = SupportedAlg,
            RequestObjectEncryptionEnc = SupportedEnc,
            AuthorizationEncryptedResponseAlg = SupportedAlg,
            AuthorizationEncryptedResponseEnc = SupportedEnc,
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.Null(result);
    }

    // RFC 7591 section 3.2.2: an unsupported algorithm is invalid_client_metadata, not invalid_request.
    [Theory]
    [InlineData(ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg)]
    [InlineData(ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseAlg)]
    [InlineData(ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseAlg)]
    [InlineData(ClientRegistrationRequest.Parameters.RequestObjectEncryptionAlg)]
    [InlineData(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseAlg)]
    public async Task ValidateAsync_WithUnsupportedKeyManagementAlg_ShouldReturnError(string wireName)
    {
        const string unsupported = EncryptionAlgorithms.KeyManagement.Rsa1_5;
        var request = wireName switch
        {
            ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg => Request() with { IdTokenEncryptedResponseAlg = unsupported },
            ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseAlg => Request() with { UserInfoEncryptedResponseAlg = unsupported },
            ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseAlg => Request() with { IntrospectionEncryptedResponseAlg = unsupported },
            ClientRegistrationRequest.Parameters.RequestObjectEncryptionAlg => Request() with { RequestObjectEncryptionAlg = unsupported },
            _ => Request() with { AuthorizationEncryptedResponseAlg = unsupported },
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(wireName, result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedContentEncryption_ShouldReturnError()
    {
        var request = Request() with
        {
            AuthorizationEncryptedResponseAlg = SupportedAlg,
            AuthorizationEncryptedResponseEnc = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseEnc, result.ErrorDescription);
    }

    // Dynamic Client Registration 1.0 section 2, RFC 9701 section 6 and JARM section 3 require the alg wherever
    // the matching enc is registered.
    [Theory]
    [InlineData(ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseEnc, false)]
    [InlineData(ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseEnc, false)]
    [InlineData(ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseEnc, false)]
    [InlineData(ClientRegistrationRequest.Parameters.RequestObjectEncryptionEnc, false)]
    [InlineData(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseEnc, false)]
    [InlineData(ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseEnc, true)]
    [InlineData(ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseEnc, true)]
    [InlineData(ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseEnc, true)]
    [InlineData(ClientRegistrationRequest.Parameters.RequestObjectEncryptionEnc, true)]
    [InlineData(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseEnc, true)]
    public async Task ValidateAsync_AContentEncryptionAlgorithm_IsRefusedWithoutItsKeyManagementAlgorithm(
        string wireName, bool withAlgorithm)
    {
        var alg = withAlgorithm ? SupportedAlg : null;
        var request = wireName switch
        {
            ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseEnc =>
                Request() with { IdTokenEncryptedResponseEnc = SupportedEnc, IdTokenEncryptedResponseAlg = alg },
            ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseEnc =>
                Request() with { UserInfoEncryptedResponseEnc = SupportedEnc, UserInfoEncryptedResponseAlg = alg },
            ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseEnc =>
                Request() with { IntrospectionEncryptedResponseEnc = SupportedEnc, IntrospectionEncryptedResponseAlg = alg },
            ClientRegistrationRequest.Parameters.RequestObjectEncryptionEnc =>
                Request() with { RequestObjectEncryptionEnc = SupportedEnc, RequestObjectEncryptionAlg = alg },
            ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseEnc =>
                Request() with { AuthorizationEncryptedResponseEnc = SupportedEnc, AuthorizationEncryptedResponseAlg = alg },
            _ => throw new ArgumentOutOfRangeException(nameof(wireName), wireName, null),
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.Equal(withAlgorithm ? null : ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    private static ClientRegistrationRequest Registering(ClientRegistrationRequest request, string wireName, string algorithm)
        => wireName switch
        {
            ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg => request with { IdTokenEncryptedResponseAlg = algorithm },
            ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseAlg => request with { UserInfoEncryptedResponseAlg = algorithm },
            ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseAlg => request with { IntrospectionEncryptedResponseAlg = algorithm },
            ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseAlg => request with { AuthorizationEncryptedResponseAlg = algorithm },
            ClientRegistrationRequest.Parameters.RequestObjectEncryptionAlg => request with { RequestObjectEncryptionAlg = algorithm },
            _ => throw new ArgumentOutOfRangeException(nameof(wireName), wireName, null),
        };

    // OpenID Connect Core 1.0 section 10.2: an asymmetric algorithm encrypts to a key in the recipient's JWK Set,
    // so a client with neither jwks nor jwks_uri is refused. A request object is encrypted to the server instead.
    [Theory]
    [InlineData(ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseAlg, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseAlg, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseAlg, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.RequestObjectEncryptionAlg, null)]
    public async Task ValidateAsync_AnAsymmetricAlgorithmWithNoKeySet_IsRefused(string wireName, string? expected)
    {
        var request = Registering(Request() with { JwksUri = null }, wireName, SupportedAlg);

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.Equal(expected, result?.Error);
    }

    // A key set passed by value changes only by a registration, so it is judged at registration.
    [Theory]
    [InlineData("rsa encryption", null)]
    [InlineData("rsa for the algorithm", null)]
    [InlineData("empty", ErrorCodes.InvalidClientMetadata)]
    [InlineData("rsa signature", ErrorCodes.InvalidClientMetadata)]
    [InlineData("ec encryption", ErrorCodes.InvalidClientMetadata)]
    [InlineData("rsa for another algorithm", ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_AnAsymmetricAlgorithmWithAKeySetByValue_IsJudgedByItsKeys(string keys, string? expected)
    {
        JsonWebKey[] set = keys switch
        {
            "rsa encryption" => [new RsaJsonWebKey { Usage = PublicKeyUsages.Encryption }],
            "rsa for the algorithm" => [new RsaJsonWebKey { Algorithm = SupportedAlg }],
            "empty" => [],
            "rsa signature" => [new RsaJsonWebKey { Usage = PublicKeyUsages.Signature }],
            "ec encryption" => [new EllipticCurveJsonWebKey { Usage = PublicKeyUsages.Encryption }],
            "rsa for another algorithm" => [new RsaJsonWebKey { Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep }],
            _ => throw new ArgumentOutOfRangeException(nameof(keys), keys, null),
        };
        var request = Request() with
        {
            JwksUri = null,
            Jwks = new JsonWebKeySet(set),
            IdTokenEncryptedResponseAlg = SupportedAlg,
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.Equal(expected, result?.Error);
    }

    // OpenID Connect Core 1.0 section 10.2 derives a symmetric key from the client_secret, so the server must keep
    // the secret itself (client_secret_jwt). "Symmetric encryption MUST NOT be used by public" clients.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW, ClientAuthenticationMethods.ClientSecretJwt, null)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Dir, ClientAuthenticationMethods.ClientSecretJwt, null)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW, ClientAuthenticationMethods.ClientSecretBasic, ErrorCodes.InvalidClientMetadata)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Dir, ClientAuthenticationMethods.ClientSecretPost, ErrorCodes.InvalidClientMetadata)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW, ClientAuthenticationMethods.PrivateKeyJwt, ErrorCodes.InvalidClientMetadata)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW, ClientAuthenticationMethods.None, ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_ASymmetricAlgorithm_IsAcceptedOnlyWhereTheSecretIsKept(
        string algorithm, string authenticationMethod, string? expected)
    {
        var request = Request() with
        {
            JwksUri = null,
            TokenEndpointAuthMethod = authenticationMethod,
            UserInfoEncryptedResponseAlg = algorithm,
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.Equal(expected, result?.Error);
    }

    // OpenID Connect Core 1.0 section 10.2 derives a key only for AES key wrapping or direct encryption.
    [Fact]
    public async Task ValidateAsync_APasswordBasedAlgorithm_IsRefused()
    {
        var request = Request() with
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            IdTokenEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW,
        };

        var result = await _validator.ValidateAsync(CreateContext(request));

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // This server keeps the client's secrets across an RFC 7592 update, so a symmetric algorithm is judged by what
    // the stored client holds.
    [Theory]
    [InlineData(true, ClientAuthenticationMethods.ClientSecretJwt, null)]
    [InlineData(true, ClientAuthenticationMethods.ClientSecretBasic, null)]
    [InlineData(false, ClientAuthenticationMethods.ClientSecretJwt, ErrorCodes.InvalidClientMetadata)]
    [InlineData(true, ClientAuthenticationMethods.None, ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_ASymmetricAlgorithmOnUpdate_IsJudgedByTheStoredSecret(
        bool secretKept, string authenticationMethod, string? expected)
    {
        var request = Request() with
        {
            ClientId = TestConstants.DefaultClientId,
            TokenEndpointAuthMethod = authenticationMethod,
            AuthorizationEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.Aes128KW,
        };

        var result = await _validator.ValidateAsync(
            new ClientRegistrationValidationContext(request)
            {
                Operation = DynamicClientOperation.Update,
                StoredClient = new ClientInfo(TestConstants.DefaultClientId)
                {
                    ClientSecrets = [new ClientSecret { Sha512Hash = [1], Value = secretKept ? "a-client-secret" : null }],
                },
            });

        Assert.Equal(expected, result?.Error);
    }

    /// <summary>
    /// A validator built with the constructor of 2.4 judges the algorithms alone.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithoutTheAlgorithmsProvider_JudgesNoKey()
    {
        var validator = new EncryptedResponseAlgorithmsValidator(_jwtValidator.Object);
        var request = Request() with { JwksUri = null, IdTokenEncryptedResponseAlg = SupportedAlg };

        Assert.Null(await validator.ValidateAsync(CreateContext(request)));
    }
}
