// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Common.Configuration;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class EncryptedResponseAlgorithmsValidatorTests
{
    private const string SupportedAlg = EncryptionAlgorithms.KeyManagement.RsaOaep256;
    private const string SupportedEnc = EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256;

    private static readonly Uri JwksUri = new("https://client.example.com/jwks");

    private readonly Mock<IJwtAlgorithmsProvider> _jwtAlgorithms = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> _clientInfoProvider = new(MockBehavior.Strict);
    private readonly Mock<IAuthServiceKeysProvider> _serviceKeys = new(MockBehavior.Strict);
    private JsonWebKey[] _tenantKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption)];
    private readonly EncryptedResponseAlgorithmsValidator _validator;

    public EncryptedResponseAlgorithmsValidatorTests()
    {
        string[] keyManagement =
        [
            SupportedAlg,
            EncryptionAlgorithms.KeyManagement.Aes128KW,
            EncryptionAlgorithms.KeyManagement.Dir,
            EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW,
        ];
        _jwtAlgorithms.Setup(a => a.EncryptedResponseAlgorithmsSupported).Returns(keyManagement);
        _jwtAlgorithms.Setup(a => a.EncryptedResponseMethodsSupported).Returns([SupportedEnc]);
        _jwtAlgorithms.Setup(a => a.RequestObjectEncryptionAlgValuesSupported).Returns(keyManagement);
        _jwtAlgorithms.Setup(a => a.RequestObjectEncryptionEncValuesSupported).Returns([SupportedEnc]);
        _serviceKeys
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, false))
            .Returns(() => _tenantKeys.ToAsyncEnumerable());
        _validator = new EncryptedResponseAlgorithmsValidator(
            _jwtAlgorithms.Object,
            _serviceKeys.Object,
            _clientInfoProvider.Object,
            TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());
    }

    private static ClientRegistrationValidationContext CreateContext(ClientRegistrationRequest request)
        => new(request);

    private static ClientRegistrationRequest Request()
        => new() { RedirectUris = [TestConstants.DefaultRedirectUri], JwksUri = JwksUri };

    [Fact]
    public async Task ValidateAsync_WithNoAlgorithms_ShouldReturnNull()
    {
        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(Request()));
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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseEnc, result.ErrorDescription);
    }

    // Issuance encrypts what the server sends and decryption opens request objects, so each algorithm is judged
    // by the list of the side that carries it out.
    [Theory]
    [InlineData(ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg, EncryptionAlgorithms.KeyManagement.RsaOaep, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.UserInfoEncryptedResponseAlg, EncryptionAlgorithms.KeyManagement.RsaOaep, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.IntrospectionEncryptedResponseAlg, EncryptionAlgorithms.KeyManagement.RsaOaep, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.AuthorizationEncryptedResponseAlg, EncryptionAlgorithms.KeyManagement.RsaOaep, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientRegistrationRequest.Parameters.RequestObjectEncryptionAlg, EncryptionAlgorithms.KeyManagement.RsaOaep, null)]
    [InlineData(ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg, EncryptionAlgorithms.KeyManagement.EcdhEs, null)]
    [InlineData(ClientRegistrationRequest.Parameters.RequestObjectEncryptionAlg, EncryptionAlgorithms.KeyManagement.EcdhEs, ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_AnAlgorithm_IsJudgedByTheSideThatCarriesItOut(
        string wireName, string algorithm, string? expected)
    {
        _jwtAlgorithms.Setup(a => a.EncryptedResponseAlgorithmsSupported).Returns([EncryptionAlgorithms.KeyManagement.EcdhEs]);
        _jwtAlgorithms.Setup(a => a.RequestObjectEncryptionAlgValuesSupported).Returns([EncryptionAlgorithms.KeyManagement.RsaOaep]);

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, CreateContext(Registering(Request(), wireName, algorithm)));

        Assert.Equal(expected, result?.Error);
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(true, ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_AContentEncryptionAlgorithm_IsJudgedByTheSideThatCarriesItOut(
        bool requestObject, string? expected)
    {
        const string onlyIssued = EncryptionAlgorithms.ContentEncryption.Aes256Gcm;
        _jwtAlgorithms.Setup(a => a.EncryptedResponseMethodsSupported).Returns([onlyIssued]);
        var request = requestObject
            ? Request() with { RequestObjectEncryptionAlg = SupportedAlg, RequestObjectEncryptionEnc = onlyIssued }
            : Request() with { IdTokenEncryptedResponseAlg = SupportedAlg, IdTokenEncryptedResponseEnc = onlyIssued };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

        Assert.Equal(expected, result?.Error);
    }

    // A request object is opened by the tenant's published encryption keys, so its algorithm must be one they open.
    // A key declaring an algorithm opens that one alone (RFC 8725 section 3.1).
    [Theory]
    [InlineData("rsa for RSA-OAEP-256", EncryptionAlgorithms.KeyManagement.RsaOaep256, null)]
    [InlineData("rsa for RSA-OAEP-256", EncryptionAlgorithms.KeyManagement.RsaOaep, ErrorCodes.InvalidClientMetadata)]
    [InlineData("rsa", EncryptionAlgorithms.KeyManagement.RsaOaep, null)]
    [InlineData("rsa", EncryptionAlgorithms.KeyManagement.EcdhEs, ErrorCodes.InvalidClientMetadata)]
    [InlineData("none", EncryptionAlgorithms.KeyManagement.RsaOaep256, ErrorCodes.InvalidClientMetadata)]
    public async Task ValidateAsync_ARequestObjectAlgorithm_IsJudgedByWhatTheTenantsKeysOpen(
        string keys, string algorithm, string? expected)
    {
        _tenantKeys = keys switch
        {
            "rsa for RSA-OAEP-256" =>
                [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption) with { Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 }],
            "rsa" => [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption)],
            "none" => [],
            _ => throw new ArgumentOutOfRangeException(nameof(keys), keys, null),
        };
        _jwtAlgorithms.Setup(a => a.RequestObjectEncryptionAlgValuesSupported).Returns(
        [
            EncryptionAlgorithms.KeyManagement.RsaOaep,
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            EncryptionAlgorithms.KeyManagement.EcdhEs,
        ]);

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, CreateContext(Request() with { RequestObjectEncryptionAlg = algorithm }));

        Assert.Equal(expected, result?.Error);
    }

    // A tenant's symmetric key is never published, so no client can encrypt a request object to it: symmetric
    // request object algorithms are refused.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Dir)]
    public async Task ValidateAsync_ASymmetricRequestObjectAlgorithm_IsRefused(string algorithm)
    {
        _tenantKeys =
        [
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption),
            new OctetJsonWebKey
            {
                Algorithm = algorithm,
                Usage = PublicKeyUsages.Encryption,
                KeyValue = new byte[32],
            },
        ];
        _jwtAlgorithms.Setup(a => a.RequestObjectEncryptionAlgValuesSupported).Returns([algorithm]);
        var request = Request() with
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            RequestObjectEncryptionAlg = algorithm,
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(request));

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
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId)
            {
                ClientSecrets = [new ClientSecret { Sha512Hash = [1], Value = secretKept ? "a-client-secret" : null }],
            });
        var request = Request() with
        {
            ClientId = TestConstants.DefaultClientId,
            TokenEndpointAuthMethod = authenticationMethod,
            AuthorizationEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.Aes128KW,
        };

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, CreateContext(request) with { Operation = DynamicClientOperation.Update });

        Assert.Equal(expected, result?.Error);
    }
}
