// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.DependencyInjection;
using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using System.Linq;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientInformation;

// The profile's and the validator's own cases stay green if a site stops passing the tolerance across.
public class ProfileClockSkewReachesValidationTests
{
    private static async Task<ValidationParameters> CaptureParameters(ClientSecurityProfile profile)
    {
        ValidationParameters? captured = null;

        var tokenValidator = new Mock<IJsonWebTokenValidator>();
        tokenValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, parameters) => captured = parameters)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));

        var clientInfoProvider = new Mock<IClientInfoProvider>();
        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync(ClientAbsence.Unknown);

        var authenticator = new ClientSecretJwtAuthenticator(
            NullLogger<ClientSecretJwtAuthenticator>.Instance,
            TimeProvider.System,
            new Mock<IReplayCache>().Object,
            ClientSecretJwtServices.With(new ProfiledJwtValidator(tokenValidator.Object), TimeProvider.System),
            DefaultOidcOptions.Monitor());

        await authenticator.TryAuthenticateClientAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant(), new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            // A header naming HS256, so the assertion is one client_secret_jwt reads
            ClientAssertion = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.signature",
        }, clientInfoProvider.Object);

        return captured.NotNull(nameof(captured));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.None)]
    public async Task SoftwareStatementValidator_CarriesTheProfilesTolerance(
        ClientSecurityProfile profile)
    {
        ValidationParameters? captured = null;

        var tokenValidator = new Mock<IJsonWebTokenValidator>();
        tokenValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, parameters) => captured = parameters)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));

        var options = new Mock<IOptionsMonitor<OidcOptions>>();
        options
            .SetupGet(o => o.CurrentValue)
            .Returns(new OidcOptions
            {
                SoftwareStatement = new SoftwareStatementOptions
                {
                    TrustedIssuers =
                    [
                        new TrustedIssuer
                        {
                            Issuer = "https://issuer.example.com",
                            JwksUri = new Uri("https://issuer.example.com/jwks"),
                        },
                    ],
                },
            });

        var validator = new SoftwareStatementValidator(
            NullLogger<SoftwareStatementValidator>.Instance,
            new ProfiledJwtValidator(tokenValidator.Object),
            options.Object,
            new Mock<ISecureHttpFetcher>().Object,
            SingleIssuer.LicensedCatalog);

        await validator.ValidateAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant(), new ClientRegistrationValidationContext(
            new ClientRegistrationRequest { SoftwareStatement = "header.payload.signature" }));

        Assert.Equal(
            SecurityProfileRequirements.Resolve(profile).ClockSkewOrDefault(),
            captured.NotNull(nameof(captured)).ClockSkew);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.None)]
    public async Task ClientJwtValidator_CarriesTheProfilesTolerance(
        ClientSecurityProfile profile)
    {
        ValidationParameters? captured = null;

        var tokenValidator = new Mock<IJsonWebTokenValidator>();
        tokenValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, parameters) => captured = parameters)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));

        var requestInfoProvider = new Mock<IRequestInfoProvider>();
        requestInfoProvider.Setup(p => p.RequestUri).Returns(new Uri("https://auth.example.com"));

        var serviceKeys = new Mock<IAuthServiceKeysProvider>();
        serviceKeys
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var validator = new ClientJwtValidator(
            NullLogger<ClientJwtValidator>.Instance,
            requestInfoProvider.Object,
            new ProfiledJwtValidator(tokenValidator.Object),
            new Mock<IClientKeysProvider>().Object,
            serviceKeys.Object,
            TimeProvider.System, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());

        await validator.ValidateAsync(new TestIssuer { DefaultSecurityProfile = profile }.ToTenant(), null, new Mock<IClientInfoProvider>().Object, "header.payload.signature", TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.Equal(
            SecurityProfileRequirements.Resolve(profile).ClockSkewOrDefault(),
            captured.NotNull(nameof(captured)).ClockSkew);
    }

    // The library's own tolerance is none, which would refuse a bearer assertion over a second of clock drift.
    [Fact]
    public async Task WithNoProfile_TheProfilesOwnToleranceReachesTheValidator()
    {
        var expected = SecurityProfileRequirements.Resolve(ClientSecurityProfile.None).DefaultClockSkew;
        var parameters = await CaptureParameters(ClientSecurityProfile.None);

        Assert.Equal(expected, parameters.ClockSkew);
        Assert.NotEqual(ClockSkew.None, parameters.ClockSkew);
    }
}
