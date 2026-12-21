// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;

using Abblix.Jwt;
using Abblix.Oidc.Server.Endpoints.Configuration;
using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

using Moq;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Configuration;

public class JwtAlgorithmsProviderTests
{
    private readonly Mock<IJsonWebTokenCreator> _creator = new(MockBehavior.Strict);
    private readonly Mock<IJsonWebTokenValidator> _validator = new(MockBehavior.Strict);

    private JwtAlgorithmsProvider CreateProvider() => new(_creator.Object, _validator.Object, TestEncryptionAlgorithms.Every);

    [Fact]
    public void DpopSigningAlgorithmsSupported_ValidatorReturnsNothingInWhitelist_ReturnsEmpty()
    {
        // Validator supports only an HMAC alg the DPoP whitelist deliberately excludes.
        _validator.Setup(v => v.SigningAlgorithmsSupported).Returns(["HS256"]);

        var result = CreateProvider().DpopSigningAlgorithmsSupported.ToArray();

        Assert.Empty(result);
    }

    [Fact]
    public void DpopSigningAlgorithmsSupported_ValidatorReturnsFullWhitelist_ReturnsFullWhitelist()
    {
        _validator.Setup(v => v.SigningAlgorithmsSupported).Returns(DPoPAlgorithms.Allowed);

        var result = CreateProvider().DpopSigningAlgorithmsSupported.ToArray();

        Assert.Equal(
            DPoPAlgorithms.Allowed.OrderBy(a => a),
            result.OrderBy(a => a));
    }

    [Fact]
    public void DpopSigningAlgorithmsSupported_PartialOverlap_ReturnsOnlyIntersection()
    {
        // RS256 / ES256 are in the whitelist; HS256 is not.
        _validator.Setup(v => v.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, "HS256", SigningAlgorithms.ES256]);

        var result = CreateProvider().DpopSigningAlgorithmsSupported.ToArray();

        Assert.Equal(
            new[] { SigningAlgorithms.RS256, SigningAlgorithms.ES256 }.OrderBy(a => a),
            result.OrderBy(a => a));
    }

    [Fact]
    public void RequestObjectEncryptionAlgValuesSupported_ForwardsValidatorKeyManagementAlgorithms()
    {
        string[] keyManagement =
        [
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
        ];
        _validator.Setup(v => v.EncryptionAlgorithmsSupported).Returns(keyManagement);

        var result = CreateProvider().RequestObjectEncryptionAlgValuesSupported.ToArray();

        Assert.Equal(keyManagement, result);
    }

    [Fact]
    public void RequestObjectEncryptionEncValuesSupported_ForwardsValidatorContentEncryptionAlgorithms()
    {
        string[] contentEncryption =
        [
            EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
        ];
        _validator.Setup(v => v.EncryptionMethodsSupported).Returns(contentEncryption);

        var result = CreateProvider().RequestObjectEncryptionEncValuesSupported.ToArray();

        Assert.Equal(contentEncryption, result);
    }

    [Fact]
    public void AuthorizationSigningAlgValuesSupported_ForwardsCreatorSignedResponseAlgorithms()
    {
        // JARM responses are signed with the same service keys as ID tokens - the creator's signing set.
        string[] signing = [SigningAlgorithms.RS256, SigningAlgorithms.ES256];
        _creator.Setup(c => c.SignedResponseAlgorithmsSupported).Returns(signing);

        var result = CreateProvider().AuthorizationSigningAlgValuesSupported.ToArray();

        Assert.Equal(signing, result);
    }

    [Fact]
    public void ClientAddressedSigningLists_ExcludeHmacAlgorithms()
    {
        _creator.Setup(c => c.SignedResponseAlgorithmsSupported).Returns(
        [
            SigningAlgorithms.RS256, SigningAlgorithms.ES256,
            SigningAlgorithms.HS256, SigningAlgorithms.HS384, SigningAlgorithms.HS512,
        ]);
        var provider = CreateProvider();

        string[] expected = [SigningAlgorithms.RS256, SigningAlgorithms.ES256];
        Assert.Equal(expected, provider.SignedResponseAlgorithmsSupported.ToArray());
        Assert.Equal(expected, provider.AuthorizationSigningAlgValuesSupported.ToArray());
        Assert.Equal(expected, provider.IntrospectionSigningAlgValuesSupported.ToArray());
    }

    // The creator encrypts JWTs sent to a client, so registration and discovery judge them by the creator's lists.
    [Fact]
    public void ClientAddressedEncryptionLists_ForwardTheCreatorsAlgorithms()
    {
        string[] keyManagement = [EncryptionAlgorithms.KeyManagement.RsaOaep256];
        string[] contentEncryption = [EncryptionAlgorithms.ContentEncryption.Aes256Gcm];
        _creator.Setup(c => c.EncryptedResponseAlgorithmsSupported).Returns(keyManagement);
        _creator.Setup(c => c.EncryptedResponseMethodsSupported).Returns(contentEncryption);
        var provider = CreateProvider();

        Assert.Equal(keyManagement, provider.EncryptedResponseAlgorithmsSupported.ToArray());
        Assert.Equal(keyManagement, provider.AuthorizationEncryptionAlgValuesSupported.ToArray());
        Assert.Equal(keyManagement, provider.IntrospectionEncryptionAlgValuesSupported.ToArray());
        Assert.Equal(contentEncryption, provider.EncryptedResponseMethodsSupported.ToArray());
        Assert.Equal(contentEncryption, provider.AuthorizationEncryptionEncValuesSupported.ToArray());
        Assert.Equal(contentEncryption, provider.IntrospectionEncryptionEncValuesSupported.ToArray());
    }

    // OpenID Connect Core 1.0 section 10.2 derives a key from the client secret only for AES key wrapping and dir,
    // so a password-based algorithm serves no client.
    [Fact]
    public void ClientAddressedEncryptionAlgValues_LeaveOutAlgorithmsNoClientKeyServes()
    {
        string[] keyManagement =
        [
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            EncryptionAlgorithms.KeyManagement.Aes128KW,
            EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
            EncryptionAlgorithms.KeyManagement.Dir,
            EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW,
            EncryptionAlgorithms.KeyManagement.Pbes2HmacSha384Aes192KW,
            EncryptionAlgorithms.KeyManagement.Pbes2HmacSha512Aes256KW,
        ];
        string[] served = keyManagement[..4];
        _creator.Setup(c => c.EncryptedResponseAlgorithmsSupported).Returns(keyManagement);

        Assert.Equal(served, CreateProvider().EncryptedResponseAlgorithmsSupported.ToArray());
        Assert.Equal(served, CreateProvider().AuthorizationEncryptionAlgValuesSupported.ToArray());
        Assert.Equal(served, CreateProvider().IntrospectionEncryptionAlgValuesSupported.ToArray());
    }

    // RFC 8414 section 2 and OIDC Discovery 1.0 section 3 forbid "none" here, and HS* stay for client_secret_jwt.
    [Fact]
    public void TokenEndpointAuthSigningAlgValuesSupported_ExcludesNone_KeepsHmac()
    {
        _validator.Setup(v => v.SigningAlgorithmsSupported).Returns(
            [SigningAlgorithms.None, SigningAlgorithms.RS256, SigningAlgorithms.HS256]);

        var result = CreateProvider().TokenEndpointAuthSigningAlgValuesSupported.ToArray();

        Assert.DoesNotContain(SigningAlgorithms.None, result);
        Assert.Contains(SigningAlgorithms.RS256, result);
        Assert.Contains(SigningAlgorithms.HS256, result);
    }

    // CIBA Core section 7.1.1 requires an asymmetric signature, so "none" and every HS* are excluded.
    [Fact]
    public void BackChannelAuthenticationRequestSigningAlgValuesSupported_ExcludesNoneAndHmac()
    {
        _validator.Setup(v => v.SigningAlgorithmsSupported).Returns(
        [
            SigningAlgorithms.None,
            SigningAlgorithms.RS256, SigningAlgorithms.ES256,
            SigningAlgorithms.HS256, SigningAlgorithms.HS384, SigningAlgorithms.HS512,
        ]);

        var result = CreateProvider().BackChannelAuthenticationRequestSigningAlgValuesSupported.ToArray();

        Assert.Equal(
            new[] { SigningAlgorithms.RS256, SigningAlgorithms.ES256 }.OrderBy(a => a),
            result.OrderBy(a => a));
    }
}
