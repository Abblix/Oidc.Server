// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class ServiceTokensAlgorithmsValidatorTests
{
    private static readonly string[] RegisteredSigningAlgorithms =
        [SigningAlgorithms.RS256, SigningAlgorithms.RS384, SigningAlgorithms.ES256];

    private static readonly string[] RegisteredKeyManagementAlgorithms =
        [EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.KeyManagement.RsaOaep];

    private readonly ServiceTokensAlgorithmsValidator _validator;

    public ServiceTokensAlgorithmsValidatorTests()
    {
        var jwtCreator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        jwtCreator.SetupGet(c => c.SignedResponseAlgorithmsSupported).Returns(RegisteredSigningAlgorithms);
        jwtCreator.SetupGet(c => c.EncryptedResponseAlgorithmsSupported).Returns(RegisteredKeyManagementAlgorithms);

        _validator = new ServiceTokensAlgorithmsValidator(jwtCreator.Object);
    }

    [Fact]
    public void Validate_DefaultOptions_Succeeds()
    {
        var result = _validator.Validate(null, new OidcOptions());

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Fact]
    public void Validate_UnknownSigningAlgorithm_Fails()
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = "made-up-alg";

        var result = _validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(result.Failures, f => f.Contains("AccessToken.Signing.Algorithm"));
    }

    [Fact]
    public void Validate_UnknownEncryptionAlgorithm_Fails()
    {
        var options = new OidcOptions();
        options.ServiceTokens.RefreshToken.Encryption = new JwtEncryptionSettings { Algorithm = "made-up-alg" };

        var result = _validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(result.Failures, f => f.Contains("RefreshToken.Encryption.Algorithm"));
    }

    [Fact]
    public void Validate_RegisteredExplicitAlgorithms_Succeeds()
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.ES256;
        options.ServiceTokens.AccessToken.Encryption = new JwtEncryptionSettings
        {
            Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
        };
        // No Algorithm: it is derived from the key
        options.ServiceTokens.RefreshToken.Encryption = new JwtEncryptionSettings();

        var result = _validator.Validate(null, options);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    // Whether a key exists is a question about each tenant, answered by
    // ServiceTokenEncryptionKeysCheck.
    [Fact]
    public void Validate_EncryptRequired_IsNotJudgedHere()
    {
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Encrypt = true;

        var result = _validator.Validate(null, options);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }
}
