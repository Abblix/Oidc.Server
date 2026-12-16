// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

// FAPI 1.0 Part 2 sections 8.6 and 8.6.1 and FAPI 2.0 section 5.4.1 "when creating or processing JWTs".
public class ProfiledJwtValidatorTests
{
    private const string Jwt = "header.payload.signature";

    private static readonly SecurityProfileRequirements Fapi1 =
        SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced);

    private static readonly SecurityProfileRequirements Unprofiled =
        SecurityProfileRequirements.Resolve(ClientSecurityProfile.None);

    private readonly Mock<IJsonWebTokenValidator> _validator = new(MockBehavior.Strict);

    private ValidationParameters? _seen;

    private ProfiledJwtValidator Guard()
    {
        _validator
            .Setup(v => v.ValidateAsync(Jwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, parameters) => _seen = parameters)
            .ReturnsAsync(new JsonWebToken());
        return new ProfiledJwtValidator(_validator.Object);
    }

    private static ValidationParameters Parameters(
        IReadOnlySet<string>? allowed = null,
        System.Func<string, bool>? keyManagement = null)
        => new()
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            AllowedSigningAlgorithms = allowed,
            ValidateKeyManagementAlgorithm = keyManagement,
        };

    [Fact]
    public async Task TheProfilesAlgorithms_AreStamped()
    {
        await Guard().ValidateAsync(Fapi1, Jwt, Parameters());

        Assert.Equal([SigningAlgorithms.ES256, SigningAlgorithms.PS256], _seen!.AllowedSigningAlgorithms!.Order());
        Assert.False(_seen.ValidateKeyManagementAlgorithm!(EncryptionAlgorithms.KeyManagement.Rsa1_5));
        Assert.True(_seen.ValidateKeyManagementAlgorithm(EncryptionAlgorithms.KeyManagement.RsaOaep256));
    }

    [Fact]
    public async Task ACallersList_IsIntersectedWithTheProfiles()
    {
        await Guard().ValidateAsync(
            Fapi1, Jwt, Parameters(new HashSet<string> { SigningAlgorithms.RS256, SigningAlgorithms.ES256 }));

        Assert.Equal([SigningAlgorithms.ES256], _seen!.AllowedSigningAlgorithms!.ToArray());
    }

    // The validator takes an empty list for no list at all.
    [Fact]
    public async Task ListsSharingNothing_RefuseWithoutValidating()
    {
        var result = await Guard().ValidateAsync(Fapi1, Jwt, Parameters(new HashSet<string> { SigningAlgorithms.RS256 }));

        Assert.True(result.TryGetFailure(out _));
        _validator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()), Times.Never);
    }

    [Fact]
    public async Task ACallersKeyManagementJudgement_IsKeptBesideTheProfiles()
    {
        var asked = new List<string>();

        await Guard().ValidateAsync(Fapi1, Jwt, Parameters(keyManagement: algorithm =>
        {
            asked.Add(algorithm);
            return algorithm != EncryptionAlgorithms.KeyManagement.RsaOaep;
        }));

        Assert.False(_seen!.ValidateKeyManagementAlgorithm!(EncryptionAlgorithms.KeyManagement.RsaOaep));
        Assert.False(_seen.ValidateKeyManagementAlgorithm(EncryptionAlgorithms.KeyManagement.Rsa1_5));
        Assert.True(_seen.ValidateKeyManagementAlgorithm(EncryptionAlgorithms.KeyManagement.RsaOaep256));
        Assert.Equal(3, asked.Count);
    }

    [Fact]
    public async Task WithoutAProfile_TheCallersParametersStand()
    {
        await Guard().ValidateAsync(Unprofiled, Jwt, Parameters());

        Assert.Null(_seen!.AllowedSigningAlgorithms);
        Assert.True(_seen.ValidateKeyManagementAlgorithm?.Invoke(EncryptionAlgorithms.KeyManagement.Rsa1_5) ?? true);
    }
}
