// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.ResponseObject;

public class ResponseJwtBuilderTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string EncodedJwt = "header.payload.signature";

    private readonly Mock<IJsonWebTokenCreator> _jwtCreator = new(MockBehavior.Strict);
    private readonly Mock<IClientKeysProvider> _clientKeys = new(MockBehavior.Strict);
    private readonly Mock<IAuthServiceKeysProvider> _serviceKeys = new(MockBehavior.Strict);
    private readonly FakeTimeProvider _timeProvider;

    private readonly ResponseJwtBuilder _builder;
    private readonly ClientInfo _client = new(ClientId);

    private readonly JsonWebKey _signingKeyRs256 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-rs256", Algorithm = SigningAlgorithms.RS256 };
    private readonly JsonWebKey _clientEncryptionKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "client-enc", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 };
    private readonly DateTimeOffset _now = new(2026, 6, 2, 12, 0, 0, TimeSpan.Zero);

    public ResponseJwtBuilderTests()
    {
        _timeProvider = new FakeTimeProvider(_now);
        _serviceKeys.Setup(p => p.GetSigningKeys(TestTenant.Matched, true)).Returns(new[] { _signingKeyRs256 }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.EncryptedResponseAlgorithmsSupported)
            .Returns([EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.KeyManagement.RsaOaep256]);

        // A real ClientJwtFormatter over the same mocks, so the IssueAsync assertions cover JARM end to end
        var clientJwtFormatter = new ClientJwtFormatter(
            NullLogger<ClientJwtFormatter>.Instance,
            new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every),
            new ClientEncryptionKeyResolver(
                new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every), _clientKeys.Object, TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
            _serviceKeys.Object, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered);

        _builder = new ResponseJwtBuilder(
            clientJwtFormatter,
            _timeProvider,
            Options.Create(new OidcOptions()));
    }

    // The callback writes into it during the call, so it is read after awaiting BuildAsync
    private sealed class IssuedToken
    {
        public JsonWebToken Token { get; set; } = null!;
        public JsonWebKey? EncryptionKey { get; set; }
        public string KeyAlgorithm { get; set; } = null!;
        public string ContentAlgorithm { get; set; } = null!;
    }

    private IssuedToken CaptureIssue()
    {
        var captured = new IssuedToken();

        _jwtCreator
            .Setup(c => c.IssueAsync(
                It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), It.IsAny<JsonWebKey?>(),
                It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey?, JsonWebKey?, string, string>((t, _, enc, ka, ca) =>
            {
                captured.Token = t;
                captured.EncryptionKey = enc;
                captured.KeyAlgorithm = ka;
                captured.ContentAlgorithm = ca;
            })
            .ReturnsAsync(EncodedJwt);

        return captured;
    }

    [Fact]
    public async Task BuildAsync_SignedOnly_PopulatesJarmClaimsAndSignsWithDefaultRs256()
    {
        var capture = CaptureIssue();

        var result = await _builder.BuildAsync(
            SingleIssuer.Tenant,
            _client, [(ResponseParameters.Code, "auth-code"), (ResponseParameters.State, "client-state")]);

        Assert.Equal(EncodedJwt, result);

        // JARM section 2.1 mandated claims.
        Assert.Equal(Issuer, capture.Token.Payload.Issuer);
        Assert.Equal([ClientId], capture.Token.Payload.Audiences);
        Assert.Equal(_now + TimeSpan.FromMinutes(10), capture.Token.Payload.ExpiresAt);

        Assert.Equal("auth-code", capture.Token.Payload[ResponseParameters.Code]!.GetValue<string>());
        Assert.Equal("client-state", capture.Token.Payload[ResponseParameters.State]!.GetValue<string>());

        // Signed with the client's algorithm (default RS256, JARM section 3).
        Assert.Equal(SigningAlgorithms.RS256, capture.Token.Header.Algorithm);
    }

    [Fact]
    public async Task BuildAsync_WithoutEncryptionAlgorithm_DoesNotEncrypt()
    {
        var capture = CaptureIssue();

        await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.Null(capture.EncryptionKey);
        _clientKeys.Verify(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()), Times.Never);
    }

    [Fact]
    public async Task BuildAsync_WithEncryptionAlgorithm_SignsThenEncryptsWithClientKey()
    {
        var capture = CaptureIssue();
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _client.AuthorizationEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;
        _client.AuthorizationEncryptedResponseEncryption = EncryptionAlgorithms.ContentEncryption.Aes256Gcm;

        await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.Same(_clientEncryptionKey, capture.EncryptionKey);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, capture.KeyAlgorithm);
        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes256Gcm, capture.ContentAlgorithm);
    }

    [Fact]
    public async Task BuildAsync_WithEncryptionAlgorithmButNoEnc_DefaultsToA128CbcHs256()
    {
        var capture = CaptureIssue();
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _client.AuthorizationEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;
        // AuthorizationEncryptedResponseEncryption is omitted, so the JARM section 3 default applies

        await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, capture.ContentAlgorithm);
    }

    [Fact]
    public async Task BuildAsync_ForAClientWhoseKeysNothingCanBeEncryptedTo_ReturnsTheRefusal()
    {
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(new JsonWebKey[]
            {
                new EllipticCurveJsonWebKey { KeyId = "ec", Curve = EllipticCurveTypes.P256 },
            }.ToAsyncEnumerable());
        _client.AuthorizationEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        var result = await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
    }

    [Fact]
    public async Task BuildAsync_WithEncryptionAlgorithmButNoEnc_IgnoresTheServerTokensContentEncryption()
    {
        var capture = CaptureIssue();
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _client.AuthorizationEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        var options = Options.Create(new OidcOptions
        {
            DefaultContentEncryptionAlgorithm = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
        });

        var builder = new ResponseJwtBuilder(
            new ClientJwtFormatter(
                NullLogger<ClientJwtFormatter>.Instance,
                new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every),
                new ClientEncryptionKeyResolver(
                    new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every), _clientKeys.Object, TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
                _serviceKeys.Object, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered),
            _timeProvider,
            options);

        await builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, capture.ContentAlgorithm);
    }

    // JARM section 3: authorization_encrypted_response_alg is the JWE algorithm REQUIRED for authorization responses
    [Fact]
    public async Task BuildAsync_EncryptsUnderTheRegisteredAlgorithm_PassingOverAKeyDeclaringAnother()
    {
        var capture = CaptureIssue();
        var other = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "other", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 };
        var plain = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "plain" };
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(new JsonWebKey[] { other, plain }.ToAsyncEnumerable());
        _client.AuthorizationEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep;

        var result = await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep, capture.KeyAlgorithm);
        Assert.Same(plain, capture.EncryptionKey);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BuildAsync_ARegisteredAlgorithmNoKeyCanBeUsedWith_IsRefused(bool keyDeclaringAnother)
    {
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns((keyDeclaringAnother
                ? new JsonWebKey[]
                {
                    new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "other", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 },
                }
                : []).ToAsyncEnumerable());
        _client.AuthorizationEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep;

        var result = await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
    }

    // JARM section 3: "The default, if omitted, is that no encryption is performed."
    [Fact]
    public async Task BuildAsync_NoRegisteredAlgorithm_SignsOnlyWhateverTheKeys()
    {
        var capture = CaptureIssue();
        _clientKeys
            .Setup(p => p.GetEncryptionKeys(It.IsAny<ClientInfo>()))
            .Returns(new JsonWebKey[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "plain" } }.ToAsyncEnumerable());

        var result = await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Null(capture.EncryptionKey);
    }

    [Fact]
    public async Task BuildAsync_HonoursClientConfiguredSigningAlgorithm()
    {
        var signingKeyRs384 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-rs384", Algorithm = SigningAlgorithms.RS384 };

        _serviceKeys
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRs256, signingKeyRs384 }.ToAsyncEnumerable());

        var capture = CaptureIssue();
        _client.AuthorizationSignedResponseAlgorithm = SigningAlgorithms.RS384;

        await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.Equal(SigningAlgorithms.RS384, capture.Token.Header.Algorithm);
    }

    // JARM section 2.3.4: the jwt shortcut means fragment for flows returning tokens and query otherwise
    [Theory]
    [InlineData(ResponseModes.QueryJwt, false, ResponseModes.Query)]
    [InlineData(ResponseModes.FragmentJwt, false, ResponseModes.Fragment)]
    [InlineData(ResponseModes.FormPostJwt, false, ResponseModes.FormPost)]
    [InlineData(ResponseModes.Jwt, false, ResponseModes.Query)]
    [InlineData(ResponseModes.Jwt, true, ResponseModes.Fragment)]
    public void ToDeliveryMode_MapsToPlaintextMode(string responseMode, bool carriesTokens, string expectedDeliveryMode)
    {
        Assert.Equal(expectedDeliveryMode, responseMode.ToDeliveryMode(carriesTokens));
    }

    [Theory]
    [InlineData(SigningAlgorithms.ES256, null)]
    [InlineData(SigningAlgorithms.RS256, ClientSecurityProfile.Fapi2)]
    public async Task BuildAsync_AResponseTheServerCannotSign_IsRefused(string algorithm, ClientSecurityProfile? profile)
    {
        _client.AuthorizationSignedResponseAlgorithm = algorithm;
        _client.SecurityProfile = profile;

        var result = await _builder.BuildAsync(SingleIssuer.Tenant, _client, [(ResponseParameters.Code, "auth-code")]);

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
    }
}
