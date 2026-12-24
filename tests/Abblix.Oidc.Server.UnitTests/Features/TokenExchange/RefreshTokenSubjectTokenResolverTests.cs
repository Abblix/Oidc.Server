// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.Time.Testing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.TokenExchange;

/// <summary>
/// Unit tests for <see cref="RefreshTokenSubjectTokenResolver"/> -- the RFC 8693 subject_token
/// resolver for refresh_token URI (own-issued JWT of typ=rt+jwt, recovers original AuthorizedGrant).
/// </summary>
public class RefreshTokenSubjectTokenResolverTests
{
    private const string TokenWire = "refresh.jwt.signature";
    private const string OriginalClientId = "client-1";

    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator = HostJwtValidator.Create();
    private readonly Mock<IRefreshTokenService> _refreshTokenService = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> _clientInfoProvider = new(MockBehavior.Strict);
    private readonly FakeTimeProvider _timeProvider = new();
    private readonly RefreshTokenSubjectTokenResolver _resolver;

    public RefreshTokenSubjectTokenResolverTests()
    {
        // The refresh token names its original client; the resolver looks that client up (its sector opens a
        // pairwise subject) before recovering the grant.
        _clientInfoProvider
            .Setup(p => p.TryFindClientAsync(OriginalClientId))
            .ReturnsAsync(new ClientInfo(OriginalClientId) { OfflineAccessAllowed = true });

        _resolver = new RefreshTokenSubjectTokenResolver(
            _jwtValidator.Object, _refreshTokenService.Object, _clientInfoProvider.Object);
    }

    // Reading the records of a superseded token revokes its owner's grant
    [Fact]
    public async Task AnotherClientsRefreshToken_IsRefusedBeforeItsRecordsAreRead()
    {
        var resolver = CreateReadingResolver(NewRefreshJwt(), out var reader);

        var result = await resolver.ResolveAsync(
            new ClientInfo("requester"), TokenWire, TokenExchangeTokenTypes.RefreshToken, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        reader.Verify(
            v => v.ReadRecordsAsync(It.IsAny<JsonWebToken>(), It.IsAny<ValidationOptions>()), Times.Never);
    }

    [Fact]
    public async Task ARefreshTokenItsRecordsRefuse_IsAnInvalidSubjectToken()
    {
        var jwt = NewRefreshJwt();
        var resolver = CreateReadingResolver(jwt, out var reader);
        reader
            .Setup(v => v.ReadRecordsAsync(jwt, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.TokenAlreadyUsed, "Token was already used"));

        var result = await resolver.ResolveAsync(
            new ClientInfo(OriginalClientId), TokenWire, TokenExchangeTokenTypes.RefreshToken, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    private RefreshTokenSubjectTokenResolver CreateReadingResolver(
        JsonWebToken jwt, out Mock<IAuthServiceJwtReader> reader)
    {
        var jwtValidator = HostJwtValidator.Reading(out reader);
        reader
            .Setup(v => v.ReadAuthenticAsync(
                TokenWire, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);
        return new RefreshTokenSubjectTokenResolver(
            jwtValidator, _refreshTokenService.Object, _clientInfoProvider.Object);
    }

    [Fact]
    public async Task ValidRefreshToken_ResolvesViaServiceLookup()
    {
        var signedInAt = _timeProvider.GetUtcNow().AddHours(-2);
        var jwt = NewRefreshJwt();
        jwt.Payload.GrantId = "the-family";
        jwt.Payload.Confirmation = new JsonWebTokenConfirmation
        {
            JwkThumbprint = "the-key",
            CertificateSha256Thumbprint = "the-certificate",
        };
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);

        var grant = new AuthorizedGrant(
            new AuthSession("user-9", "session-1", signedInAt, "https://idp.example.com")
            {
                AuthContextClassRef = "urn:example:acr",
                AuthenticationMethodReferences = ["pwd", "otp"],
            },
            new AuthorizationContext("client-1", ["openid"], null)
            {
                ProofKeyThumbprint = "the-key",
                CertificateSha256Thumbprint = "the-certificate",
            });

        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(jwt, It.IsAny<ClientInfo>()))
            .ReturnsAsync(grant);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal("user-9", ctx.Subject);
        Assert.Equal("https://idp.example.com", ctx.Issuer);
        Assert.Equal("https://idp.example.com", ctx.IdentityProvider);
        Assert.Equal(["openid"], ctx.Scope!);
        Assert.Equal("the-key", ctx.ProofKeyThumbprint);
        Assert.Equal("the-certificate", ctx.CertificateSha256Thumbprint);
        Assert.Equal("the-family", ctx.GrantId);
        Assert.Equal(jwt.Payload.ExpiresAt, ctx.ExpiresAt);
        Assert.Equal("session-1", ctx.SessionId);
        Assert.Equal(signedInAt, ctx.AuthenticationTime);
        Assert.Equal("urn:example:acr", ctx.AuthContextClassRef);
        Assert.Equal(["pwd", "otp"], ctx.AuthenticationMethodReferences!);
    }

    // A host's own service may state either member of a binding in the token alone or in the grant alone
    [Theory]
    [InlineData(null, null, "the-key", "the-certificate")]
    [InlineData("the-key", null, null, "the-certificate")]
    [InlineData(null, "the-certificate", "the-key", null)]
    [InlineData("the-key", "the-certificate", null, null)]
    public async Task ABindingTheTokenOrTheGrantStates_IsKept(
        string? keyOfToken, string? certificateOfToken, string? keyOfGrant, string? certificateOfGrant)
    {
        var jwt = NewRefreshJwt();
        if (keyOfToken is not null || certificateOfToken is not null)
        {
            jwt.Payload.Confirmation = new JsonWebTokenConfirmation
            {
                JwkThumbprint = keyOfToken,
                CertificateSha256Thumbprint = certificateOfToken,
            };
        }

        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(jwt, It.IsAny<ClientInfo>()))
            .ReturnsAsync(new AuthorizedGrant(
                new AuthSession("user-9", "session-1", _timeProvider.GetUtcNow(), "self"),
                new AuthorizationContext("client-1", ["openid"], null)
                {
                    ProofKeyThumbprint = keyOfGrant,
                    CertificateSha256Thumbprint = certificateOfGrant,
                }));

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var context));
        Assert.Equal("the-key", context.ProofKeyThumbprint);
        Assert.Equal("the-certificate", context.CertificateSha256Thumbprint);
    }

    // The refresh grant refuses such a token, so exchanging it must not be the way around
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARefreshTokenOfARevokedSession_IsRefused(bool revoked)
    {
        var session = new AuthSession("user-9", "session-1", _timeProvider.GetUtcNow(), "self");
        var jwt = NewRefreshJwt();
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(jwt, It.IsAny<ClientInfo>()))
            .ReturnsAsync(new AuthorizedGrant(session, new AuthorizationContext(OriginalClientId, ["openid"], null)));
        var cutoffs = new Mock<IRevocationCutoffChecker>(MockBehavior.Strict);
        cutoffs.Setup(c => c.IsSessionRefusedAsync(session)).ReturnsAsync(revoked);
        var resolver = new RefreshTokenSubjectTokenResolver(
            _jwtValidator.Object, _refreshTokenService.Object, _clientInfoProvider.Object, cutoffs.Object);

        var result = await resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.Equal(revoked, result.TryGetFailure(out var error));
        Assert.Equal(revoked ? ErrorCodes.InvalidRequest : null, error?.Error);
    }

    [Theory]
    [InlineData(OriginalClientId, false, true)]
    [InlineData("client-2", false, false)]
    [InlineData("client-2", true, true)]
    public async Task RefreshToken_IsResolvedForItsClientOrOnePermittedToExchangeIt(
        string presenter, bool crossClient, bool resolved)
    {
        var jwt = NewRefreshJwt();
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(jwt, It.IsAny<ClientInfo>()))
            .ReturnsAsync(new AuthorizedGrant(
                new AuthSession("user-9", "session-1", _timeProvider.GetUtcNow(), "self"),
                new AuthorizationContext(OriginalClientId, ["openid"], null)));

        var result = await _resolver.ResolveAsync(
            new ClientInfo(presenter) { AllowCrossClientSubjectTokenExchange = crossClient },
            TokenWire,
            TokenExchangeTokenTypes.RefreshToken,
            CancellationToken.None);

        Assert.Equal(resolved, result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task GrantWithAuthorizationDetails_DeepClonedIntoContext()
    {
        var jwt = NewRefreshJwt();
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);

        const string adWire = """[{"type":"payment_initiation"}]""";
        var adNode = (JsonArray)JsonNode.Parse(adWire)!;
        var grant = new AuthorizedGrant(
            new AuthSession("user-9", "session-1", _timeProvider.GetUtcNow(), "self"),
            new AuthorizationContext("client-1", ["openid"], null) { AuthorizationDetails = adNode });

        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(jwt, It.IsAny<ClientInfo>()))
            .ReturnsAsync(grant);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal(adWire, ctx.AuthorizationDetails!.ToJsonString());
        Assert.NotSame(adNode, ctx.AuthorizationDetails);
    }

    [Fact]
    public async Task JwtValidationFailure_Rejected()
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "expired"));

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("invalid", error.ErrorDescription, System.StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WrongTypHeader_Rejected()
    {
        var jwt = NewRefreshJwt();
        jwt.Header.Type = JsonWebTokenTypes.AccessToken;  // mismatch -- this is supposed to be rt+jwt
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task RefreshTokenServiceFailure_Rejected()
    {
        var jwt = NewRefreshJwt();
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(jwt);

        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(jwt, It.IsAny<ClientInfo>()))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidGrant, "token revoked"));

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("does not refer", error.ErrorDescription);
    }

    private JsonWebToken NewRefreshJwt()
    {
        var now = _timeProvider.GetUtcNow();
        return new JsonWebToken
        {
            Header = { Type = JwtTypes.RefreshToken, Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                ClientId = OriginalClientId,
                Issuer = "https://issuer.example.com",
                IssuedAt = now,
                ExpiresAt = now.AddDays(30),
            },
        };
    }
}
