// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Common;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Unit tests for <see cref="SoftwareStatementValidator"/> verifying software statement
/// validation per RFC 7591 Section 2.3.
/// </summary>
public class SoftwareStatementValidatorTests
{
    private readonly OidcOptions _oidcOptions = new();
    private readonly Mock<IJsonWebTokenValidator> _jwtValidator = new();
    private readonly Mock<ISecureHttpFetcher> _secureFetcher = new();
    private readonly SoftwareStatementValidator _validator;

    public SoftwareStatementValidatorTests()
    {
        var optionsMonitor = new Mock<IOptionsMonitor<OidcOptions>>();
        optionsMonitor.Setup(m => m.CurrentValue).Returns(() => _oidcOptions);

        _validator = new SoftwareStatementValidator(
            NullLogger<SoftwareStatementValidator>.Instance,
            _jwtValidator.Object,
            optionsMonitor.Object,
            _secureFetcher.Object);
    }

    private static ClientRegistrationValidationContext CreateContext(string? softwareStatement = null)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            SoftwareStatement = softwareStatement,
        };
        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoSoftwareStatement_WhenNotRequired_ShouldReturnNull()
    {
        _oidcOptions.SoftwareStatement.RequireSoftwareStatement = false;

        var result = await _validator.ValidateAsync(CreateContext());
        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoSoftwareStatement_WhenRequired_ShouldReturnError()
    {
        _oidcOptions.SoftwareStatement.RequireSoftwareStatement = true;

        var result = await _validator.ValidateAsync(CreateContext());

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidSoftwareStatement, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithSoftwareStatement_WhenNoTrustedIssuers_ShouldReturnError()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers = [];

        var result = await _validator.ValidateAsync(CreateContext("eyJ.fake.jwt"));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidSoftwareStatement, result.Error);
        Assert.Contains("No trusted issuers", result.ErrorDescription);
    }

    /// <summary>
    /// The keys read again on an unfamiliar kid are the trusted issuer's, fetched past the copy held, while the keys
    /// first returned come from the copy.
    /// </summary>
    [Fact]
    public async Task TheTrustedIssuersKeys_AreReadPastTheCopyOnlyForTheRefetch()
    {
        const string issuer = "https://trusted-issuer.example.com";
        var jwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json");
        _oidcOptions.SoftwareStatement.TrustedIssuers = [new TrustedIssuer { Issuer = issuer, JwksUri = jwksUri }];
        ValidationParameters? captured = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .Callback(new Action<string, ValidationParameters>((_, p) => captured = p))
            .ReturnsAsync(new JsonWebToken());
        var refused = new OidcError(ErrorCodes.ServerError, "not the subject of this test");
        _secureFetcher.Setup(f => f.FetchAsync<JsonWebKeySet>(jwksUri)).ReturnsAsync(refused);
        _secureFetcher.Setup(f => f.FetchAsync<JsonWebKeySet>(jwksUri, true)).ReturnsAsync(refused);

        await _validator.ValidateAsync(CreateContext("eyJ.valid.jwt"));
        await captured!.ResolveIssuerSigningKeys!(issuer).ToArrayAsync(TestContext.Current.CancellationToken);
        await captured.RefetchIssuerSigningKeys!(issuer).ToArrayAsync(TestContext.Current.CancellationToken);

        _secureFetcher.Verify(f => f.FetchAsync<JsonWebKeySet>(jwksUri), Times.Once);
        _secureFetcher.Verify(f => f.FetchAsync<JsonWebKeySet>(jwksUri, true), Times.Once);
    }

    /// <summary>
    /// The refusal of a token quotes what its sender wrote, its algorithm among it, so the record of it stays on one
    /// line.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_RecordsTheRefusalOnOneLine()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        using var log = new RecordingLoggerFactory();
        var validator = new SoftwareStatementValidator(
            log.CreateLogger<SoftwareStatementValidator>(),
            _jwtValidator.Object,
            Mock.Of<IOptionsMonitor<OidcOptions>>(monitor => monitor.CurrentValue == _oidcOptions),
            _secureFetcher.Object);
        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.invalid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidAlgorithm, "The algorithm is sent\r\nnext"));

        await validator.ValidateAsync(CreateContext("eyJ.invalid.jwt"));

        var record = Assert.Single(log.Entries);
        Assert.Contains("sent", record.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(record.Message, char.IsControl);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnError()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];

        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.invalid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Signature verification failed"));

        var result = await _validator.ValidateAsync(CreateContext("eyJ.invalid.jwt"));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidSoftwareStatement, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithValidJwt_AndNoApprovedSoftwareIds_ShouldReturnNull()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        _oidcOptions.SoftwareStatement.ApprovedSoftwareIds = [];

        var token = new JsonWebToken
        {
            Payload = new JsonWebTokenPayload(new JsonObject
            {
                ["software_id"] = "any-software",
            }),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateContext("eyJ.valid.jwt"));
        Assert.Null(result);
    }

    /// <summary>
    /// A signed JWT of another kind this server names, such as an access token of a trusted issuer, is refused as a
    /// software statement rather than read as one (RFC 8725 section 3.11).
    /// </summary>
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken)]
    [InlineData(JwtTypes.RegistrationAccessToken)]
    public async Task ValidateAsync_WithATokenOfAnotherKind_ShouldReturnError(string tokenType)
    {
        var result = await ValidateStatementOfType(tokenType);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidSoftwareStatement, result.Error);
    }

    /// <summary>
    /// A software statement with no type, the generic one or a type this server does not name is accepted.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData(JsonWebTokenTypes.Jwt)]
    [InlineData("software-statement+jwt")]
    public async Task ValidateAsync_WithATokenOfNoKnownKind_ShouldReturnNull(string? tokenType)
        => Assert.Null(await ValidateStatementOfType(tokenType));

    private Task<OidcError?> ValidateStatementOfType(string? tokenType)
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        _oidcOptions.SoftwareStatement.ApprovedSoftwareIds = [];

        var token = new JsonWebToken
        {
            Header = { Type = tokenType },
            Payload = new JsonWebTokenPayload(new JsonObject
            {
                ["software_id"] = "any-software",
            }),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        return _validator.ValidateAsync(CreateContext("eyJ.valid.jwt"));
    }

    [Fact]
    public async Task ValidateAsync_WithApprovedSoftwareId_ShouldReturnNull()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        _oidcOptions.SoftwareStatement.ApprovedSoftwareIds = ["approved-app"];

        var token = new JsonWebToken
        {
            Payload = new JsonWebTokenPayload(new JsonObject
            {
                ["software_id"] = "approved-app",
            }),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateContext("eyJ.valid.jwt"));
        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnapprovedSoftwareId_ShouldReturnError()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        _oidcOptions.SoftwareStatement.ApprovedSoftwareIds = ["approved-app"];

        var token = new JsonWebToken
        {
            Payload = new JsonWebTokenPayload(new JsonObject
            {
                ["software_id"] = "unapproved-app",
            }),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateContext("eyJ.valid.jwt"));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnapprovedSoftwareStatement, result.Error);
        Assert.Contains("unapproved-app", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithMissingSoftwareIdClaim_WhenApprovedListConfigured_ShouldReturnError()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        _oidcOptions.SoftwareStatement.ApprovedSoftwareIds = ["approved-app"];

        var token = new JsonWebToken
        {
            Payload = new JsonWebTokenPayload(new JsonObject()),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateContext("eyJ.valid.jwt"));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnapprovedSoftwareStatement, result.Error);
    }

    /// <summary>
    /// An update is judged under the profile the stored client is held to: the software statement of a client held to
    /// FAPI 2.0 at a server held to none is accepted only within that profile's clock tolerance.
    /// </summary>
    [Fact]
    public async Task AnUpdatesClockTolerance_IsTheStoredClientsOwnProfiles()
    {
        _oidcOptions.SoftwareStatement.TrustedIssuers =
        [
            new TrustedIssuer
            {
                Issuer = "https://trusted-issuer.example.com",
                JwksUri = new Uri("https://trusted-issuer.example.com/.well-known/jwks.json"),
            },
        ];
        ValidationParameters? captured = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync("eyJ.valid.jwt", It.IsAny<ValidationParameters>()))
            .Callback(new Action<string, ValidationParameters>((_, p) => captured = p))
            .ReturnsAsync(new JsonWebToken { Payload = new JsonWebTokenPayload(new JsonObject()) });
        var stored = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = ClientSecurityProfile.Fapi2 };
        var context = CreateContext("eyJ.valid.jwt") with
        {
            Operation = DynamicClientOperation.Update,
            StoredClient = stored,
        };

        await _validator.ValidateAsync(context);

        var fapi = SecurityProfileRequirements.For(stored, ClientSecurityProfile.None).ClockSkewOrDefault();
        Assert.NotEqual(SecurityProfileRequirements.Resolve(ClientSecurityProfile.None).ClockSkewOrDefault(), fapi);
        Assert.Equal(fapi, captured!.ClockSkew);
    }
}
