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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Microsoft.Extensions.Time.Testing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.TokenExchange;

/// <summary>
/// Unit tests for <see cref="JwtSubjectTokenResolver"/> -- the RFC 8693 subject_token resolver
/// for JWT-formatted tokens (access_token / id_token / jwt URIs).
/// </summary>
public class JwtSubjectTokenResolverTests
{
    private const string TokenWire = "header.payload.signature";
    private const string SessionId = "session-1";

    private static readonly ClientInfo Requester = new("requester");

    // RFC 8693 subject tokens are not minted for this AS, so the resolver must validate them with
    // the audience constraint dropped and the expiry required. Strict mocks assert
    // this exact option set -- a regression that re-enables audience validation fails to match.
    private const ValidationOptions SubjectTokenValidation =
        (ValidationOptions.Default & ~ValidationOptions.RequireValidAudience) | ValidationOptions.RequireExpirationTime;

    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator = HostJwtValidator.Create();
    private readonly Mock<IClientInfoProvider> _clientInfoProvider = new(MockBehavior.Strict);
    private readonly FakeTimeProvider _timeProvider = new();
    private readonly JwtSubjectTokenResolver _resolver;

    public JwtSubjectTokenResolverTests()
    {
        // These tests cover public/plain subject tokens, whose client either is unnamed or is not pairwise, so the
        // resolver never opens 'sub'.
        _clientInfoProvider
            .Setup(p => p.TryFindClientAsync("client-A"))
            .ReturnsAsync(new ClientInfo("client-A"));

        _resolver = new JwtSubjectTokenResolver(
            _jwtValidator.Object, new SubjectTypeConverter(), _clientInfoProvider.Object);
    }

    [Fact]
    public async Task ValidJwt_ReturnsContextWithSubjectIssuerScope()
    {
        var jwt = NewJwt(subject: "user-1", issuer: "https://idp.example.com");
        jwt.Payload.Scope = ["openid", "profile"];
        jwt.Payload.IdentityProvider = "local";
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal("user-1", ctx.Subject);
        Assert.Equal("https://idp.example.com", ctx.Issuer);
        Assert.Equal("local", ctx.IdentityProvider);
        Assert.Equal(["openid", "profile"], ctx.Scope!);
        Assert.Null(ctx.AuthorizationDetails);
    }

    [Fact]
    public async Task AuthorizationDetailsClaim_DeepClonedIntoContext()
    {
        const string adWire = """[{"type":"payment_initiation","actions":["initiate"]}]""";
        var jwt = NewJwt(subject: "user-1", issuer: null);
        jwt.Payload.Json[IanaClaimTypes.AuthorizationDetails] = (JsonArray)JsonNode.Parse(adWire)!;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.NotNull(ctx.AuthorizationDetails);
        Assert.Equal(adWire, ctx.AuthorizationDetails!.ToJsonString());
        // The clone must be detached from the JWT payload -- mutating one must not affect the other.
        Assert.NotSame(jwt.Payload.Json[IanaClaimTypes.AuthorizationDetails], ctx.AuthorizationDetails);
    }

    [Theory]
    [InlineData("the-family")]
    [InlineData(null)]
    public async Task WhatTheTokenTellsOfItsGrantAndSignIn_ReachesTheContext(string? grantId)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        var signedInAt = _timeProvider.GetUtcNow().AddHours(-2);
        jwt.Payload.GrantId = grantId;
        jwt.Payload.AuthenticationTime = signedInAt;
        jwt.Payload.AuthContextClassRef = "urn:example:acr";
        jwt.Payload.AuthenticationMethodReferences = ["pwd", "otp"];
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal(grantId, ctx.GrantId);
        Assert.Equal(jwt.Payload.ExpiresAt, ctx.ExpiresAt);
        Assert.Equal(SessionId, ctx.SessionId);
        Assert.Equal(signedInAt, ctx.AuthenticationTime);
        Assert.Equal("urn:example:acr", ctx.AuthContextClassRef);
        Assert.Equal(["pwd", "otp"], ctx.AuthenticationMethodReferences!);
    }

    [Fact]
    public async Task ATokenStatingNoAuthenticationTime_IsRefused()
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        jwt.Payload.AuthenticationTime = null;

        await AssertRefusedAsync(jwt);
    }

    private async Task AssertRefusedAsync(JsonWebToken jwt)
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task JwtValidationFailure_Rejected()
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "expired"));

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("invalid", error.ErrorDescription, System.StringComparison.OrdinalIgnoreCase);
    }

    public static TheoryData<string, TokenTypePolicy> TypesUnderEachUri => new()
    {
        { TokenExchangeTokenTypes.AccessToken, TokenTypePolicy.Exactly(JsonWebTokenTypes.AccessToken) },
        { TokenExchangeTokenTypes.IdToken, JwtTypes.IdTokens },
        {
            TokenExchangeTokenTypes.Jwt,
            TokenTypePolicy.OrUntyped(JsonWebTokenTypes.AccessToken, JsonWebTokenTypes.Jwt)
        },
        {
            "urn:example:token-type:partner",
            TokenTypePolicy.OrUntyped(JsonWebTokenTypes.AccessToken, JsonWebTokenTypes.Jwt)
        },
    };

    [Theory]
    [MemberData(nameof(TypesUnderEachUri))]
    public async Task ATokenOfAnotherType_IsRejected(string tokenType, TokenTypePolicy accepted)
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, TokenTypesArg.Is(accepted), SubjectTokenValidation))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "another type"));

        var result = await _resolver.ResolveAsync(Requester, TokenWire, tokenType, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        _jwtValidator.Verify(
            v => v.ValidateAsync(TokenWire, TokenTypesArg.Is(accepted), SubjectTokenValidation), Times.Once);
    }

    [Fact]
    public async Task AUriThisResolverDoesNotServe_IsRefused()
    {
        var result = await _resolver.ResolveAsync(
            Requester, TokenWire, TokenExchangeTokenTypes.RefreshToken, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        _jwtValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task MissingSubClaim_Rejected()
    {
        var jwt = NewJwt(subject: null, issuer: null);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("sub", error.ErrorDescription);
    }

    [Fact]
    public async Task IdTokenShape_OriginalClientId_DerivedFromSingleAudience()
    {
        // An id_token carries no client_id claim. The client it was minted for is the sole
        // audience, and the resolver must surface that so the handler confused-deputy guard can
        // fire. Otherwise any client could exchange any user id_token.
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["client-A"]);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal("client-A", ctx.OriginalClientId);
    }

    [Fact]
    public async Task ClientIdClaim_TakesPrecedenceOverAzpAndAudience()
    {
        // Access tokens carry client_id directly and may also list resource-server audiences
        // (RFC 8707). client_id is the authoritative origin and must win over both.
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["https://api.example.com"]);
        jwt.Payload.ClientId = "client-A";
        jwt.Payload.AuthorizedParty = "client-Z";
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal("client-A", ctx.OriginalClientId);
    }

    [Fact]
    public async Task Azp_UsedWhenClientIdAbsentAndMultipleAudiences()
    {
        // Multi-audience id_token: OIDC Core mandates azp, and the single-audience shortcut does
        // not apply. azp names the client the token was issued to.
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["client-A", "client-B"]);
        jwt.Payload.AuthorizedParty = "client-A";
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal("client-A", ctx.OriginalClientId);
    }

    [Fact]
    public async Task NoClientIdNoAzpMultipleAudiences_OriginalClientIdNull()
    {
        // Genuinely ambiguous: no client_id, no azp, more than one audience. The resolver leaves
        // origin undetermined rather than guessing; the cross-client guard then cannot narrow it.
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["a", "b"]);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Null(ctx.OriginalClientId);
    }

    // Only that client's sector opens a pairwise identifier
    [Fact]
    public async Task ATokenNamingAClientNoLongerKnown_IsRefused()
    {
        var jwt = NewJwt(subject: "pseudonym-of-client-gone", issuer: null);
        jwt.Payload.ClientId = "client-gone";
        _clientInfoProvider.Setup(p => p.TryFindClientAsync("client-gone")).ReturnsAsync((ClientInfo?)null);
        _jwtValidator.Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation)).ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    /// <summary>
    /// Every token this server issues for a session names it, the ID token of a client that does not use the session
    /// at logout excepted. A token naming none could not be refused by a revocation of its session, so it is not
    /// exchanged.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ATokenNamingNoSession_IsRefused(string? sessionId)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["client-A"]);
        jwt.Payload.SessionId = sessionId;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    private JsonWebToken NewJwt(string? subject, string? issuer, string[]? audiences = null)
    {
        var now = _timeProvider.GetUtcNow();
        var jwt = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                IssuedAt = now,
                ExpiresAt = now.AddHours(1),
                SessionId = SessionId,
                AuthenticationTime = now,
            },
        };
        if (issuer is not null) jwt.Payload.Issuer = issuer;
        if (subject is not null) jwt.Payload.Subject = subject;
        if (audiences is not null) jwt.Payload.Audiences = audiences;
        return jwt;
    }

    /// <summary>
    /// The resolver reads access tokens and ID tokens, and reports an untyped one as the generic JWT.
    /// </summary>
    [Theory]
    [InlineData(null, JsonWebTokenTypes.Jwt)]
    [InlineData(JsonWebTokenTypes.Jwt, JsonWebTokenTypes.Jwt)]
    [InlineData(JsonWebTokenTypes.AccessToken, JsonWebTokenTypes.AccessToken)]
    [InlineData("custom+jwt", null)]
    [InlineData(JwtTypes.RefreshToken, null)]
    [InlineData(JwtTypes.RegistrationAccessToken, null)]
    [InlineData(JwtTypes.InitialAccessToken, null)]
    [InlineData("id_token+jwt", null)]
    [InlineData("refresh+jwt", null)]
    [InlineData("registration+jwt", null)]
    [InlineData("initial_access+jwt", null)]
    [InlineData(JsonWebTokenTypes.LogoutToken, null)]
    [InlineData(JsonWebTokenTypes.TokenIntrospection, null)]
    public async Task TokenType_IsReported_OrRefusedAsAnotherKind(string? tokenType, string? reported)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        jwt.Header.Type = tokenType;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.Equal(reported is not null, result.TryGetSuccess(out var context));
        Assert.Equal(reported, context?.JwtTokenType);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnEmptyScopeClaim_IsAnEmptyScope_AndNoClaimIsNone(bool carriesTheClaim)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        if (carriesTheClaim)
            jwt.Payload.Scope = [];
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var context));
        Assert.Equal(carriesTheClaim, context.Scope is not null);
        Assert.Empty(context.Scope ?? []);
    }

    [Theory]
    [InlineData("the-key", null)]
    [InlineData(null, "the-certificate")]
    [InlineData(null, null)]
    public async Task WhatTheTokenIsBoundTo_IsReported(string? key, string? certificate)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        if (key is not null || certificate is not null)
        {
            jwt.Payload.Confirmation = new JsonWebTokenConfirmation
            {
                JwkThumbprint = key,
                CertificateSha256Thumbprint = certificate,
            };
        }
        _jwtValidator
            .Setup(v => v.ValidateAsync(TokenWire, SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(TokenWire, CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var context));
        Assert.Equal(key, context.ProofKeyThumbprint);
        Assert.Equal(certificate, context.CertificateSha256Thumbprint);
    }
}
