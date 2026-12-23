// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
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
using Moq;
using System;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.TokenExchange;

public class JwtSubjectTokenResolverTests
{
    private static readonly ClientInfo Requester = new("requester");

    private const string TokenWire = "header.payload.signature";

    // RFC 8693 subject tokens are not minted for this AS, so validation drops the audience constraint, and requires the
    // expiry every token it reads states. The strict mocks match this exact option set.
    private const ValidationOptions SubjectTokenValidation =
        (ValidationOptions.Default & ~ValidationOptions.RequireValidAudience) | ValidationOptions.RequireExpirationTime;

    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> _clientInfoProvider = new(MockBehavior.Strict);
    private readonly FakeTimeProvider _timeProvider = new();
    private readonly JwtSubjectTokenResolver _resolver;

    public JwtSubjectTokenResolverTests()
    {
        // Every named client is found as a public one, and a converter with no pairwise settings keeps these tests
        // decoupled from licensing
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string clientId) => new ClientInfo(clientId));

        _resolver = new JwtSubjectTokenResolver(
            _jwtValidator.Object, new FixedSubjectTypeConverter(new SubjectTypeConverter()));
    }

    [Fact]
    public async Task ValidJwt_ReturnsContextWithSubjectIssuerScope()
    {
        var jwt = NewJwt(subject: "user-1", issuer: "https://idp.example.com");
        jwt.Payload.Scope = [Scopes.OpenId, Scopes.Profile];
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, Requester, It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal("user-1", ctx.Subject);
        Assert.Equal("https://idp.example.com", ctx.Issuer);
        Assert.Equal([Scopes.OpenId, Scopes.Profile], ctx.Scope!);
        Assert.Null(ctx.AuthorizationDetails);
        Assert.Equal("session-1", ctx.SessionId);
        Assert.Equal(jwt.Payload.AuthenticationTime, ctx.AuthenticationTime);
        Assert.Equal("urn:example:acr:1", ctx.AuthContextClassRef);
        Assert.Equal(["pwd", "otp"], ctx.AuthenticationMethodReferences!);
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal(carriesTheClaim, ctx.Scope is not null);
        Assert.Empty(ctx.Scope ?? []);
    }

    // A token exchanged from it dies with that family; an empty name would be a family of its own, so none is null
    [Theory]
    [InlineData("grant_of_this_lineage")]
    [InlineData(null)]
    public async Task FamilyOfThePresentedToken_ReachesTheContext(string? grantId)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        jwt.Payload.GrantId = grantId;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal(grantId, ctx.GrantId);
    }

    // A token exchanged within the family must not outlive the presented one
    [Fact]
    public async Task ExpiryOfThePresentedToken_ReachesTheContext()
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.NotNull(jwt.Payload.ExpiresAt);
        Assert.Equal(jwt.Payload.ExpiresAt, ctx.ExpiresAt);
    }

    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken, true)]
    [InlineData(JsonWebTokenTypes.Jwt, false)]
    [InlineData(null, false)]
    public async Task AudienceOfThePresentedToken_ReachesTheContext_OnlyForAnAccessToken(string? type, bool carried)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        jwt.Header.Type = type;
        jwt.Payload.Audiences = ["https://mcp.example.com/", "https://other.example.com/"];
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        if (carried)
            Assert.Equal(["https://mcp.example.com/", "https://other.example.com/"], ctx.Audiences!);
        else
            Assert.Null(ctx.Audiences);
    }

    // The exchange must prove the binding as any other use of the token must (RFC 9449 section 7, RFC 8705 section 3)
    [Theory]
    [InlineData("the-dpop-key-thumbprint", null)]
    [InlineData(null, "the-certificate-thumbprint")]
    [InlineData(null, null)]
    public async Task TheBindingOfThePresentedToken_ReachesTheContext(string? jwkThumbprint, string? certificateThumbprint)
    {
        var jwt = NewJwt(subject: "user-1", issuer: null);
        if (jwkThumbprint is not null || certificateThumbprint is not null)
        {
            jwt.Payload.Confirmation = new JsonWebTokenConfirmation
            {
                JwkThumbprint = jwkThumbprint,
                CertificateSha256Thumbprint = certificateThumbprint,
            };
        }
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal(jwkThumbprint, ctx.ProofKeyThumbprint);
        Assert.Equal(certificateThumbprint, ctx.CertificateSha256Thumbprint);
    }

    [Fact]
    public async Task AuthorizationDetailsClaim_DeepClonedIntoContext()
    {
        const string adWire = """[{"type":"payment_initiation","actions":["initiate"]}]""";
        var jwt = NewJwt(subject: "user-1", issuer: null);
        jwt.Payload.Json[IanaClaimTypes.AuthorizationDetails] = (JsonArray)JsonNode.Parse(adWire)!;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.NotNull(ctx.AuthorizationDetails);
        Assert.Equal(adWire, ctx.AuthorizationDetails.ToJsonString());
        // The clone must be detached from the JWT payload -- mutating one must not affect the other.
        Assert.NotSame(jwt.Payload.Json[IanaClaimTypes.AuthorizationDetails], ctx.AuthorizationDetails);
    }

    [Fact]
    public async Task JwtValidationFailure_Rejected()
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "expired"));

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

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
    };

    [Theory]
    [MemberData(nameof(TypesUnderEachUri))]
    public async Task ATokenOfAnotherType_IsRejected(string tokenType, TokenTypePolicy accepted)
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, TokenTypesArg.Is(accepted), SubjectTokenValidation))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "another type"));

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(tokenType), CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task AUriThisResolverDoesNotServe_IsRefused()
    {
        var result = await _resolver.ResolveAsync(
            SingleIssuer.Tenant,
            Requester,
            _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.RefreshToken), CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        _jwtValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task MissingSubClaim_Rejected()
    {
        var jwt = NewJwt(subject: null, issuer: null);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("sub", error.ErrorDescription);
    }

    [Fact]
    public async Task IdTokenShape_OriginalClientId_DerivedFromSingleAudience()
    {
        // An id_token carries no client_id, so its sole audience is surfaced as the client it was minted for.
        // Otherwise any client could exchange any user's id_token.
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["client-A"]);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Null(ctx.OriginalClientId);
    }

    // A token naming no session could not be refused by a revocation of it. Only an ID token of a client that does not
    // use the session at logout names none
    [Fact]
    public async Task ATokenNamingNoSession_IsRefused()
    {
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["client-A"]);
        jwt.Payload.SessionId = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.IdToken), CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // The exchanged token states when the end user signed in, which must not be answered with the exchange's time
    [Fact]
    public async Task ATokenStatingNoAuthenticationTime_IsRefused()
    {
        var jwt = NewJwt(subject: "user-1", issuer: null, audiences: ["client-A"]);
        jwt.Payload.AuthenticationTime = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.IdToken), CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Theory]
    [InlineData("https://upstream.example.com")]
    [InlineData(null)]
    public async Task IdentityProviderOfThePresentedToken_ReachesTheContext(string? identityProvider)
    {
        var jwt = NewJwt(subject: "user-1", issuer: "https://issuer.example.com");
        jwt.Payload.IdentityProvider = identityProvider;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.Jwt), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Equal(identityProvider, ctx.IdentityProvider);
        Assert.Equal("https://issuer.example.com", ctx.Issuer);
    }

    [Fact]
    public async Task AnIdToken_StatesNoIdentityProvider_SoItsIssuerStandsIn()
    {
        var jwt = NewJwt(subject: "user-1", issuer: "https://issuer.example.com", audiences: ["client-A"]);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.IdToken), CancellationToken.None);

        Assert.True(result.TryGetSuccess(out var ctx));
        Assert.Null(ctx.IdentityProvider);
        Assert.Equal("https://issuer.example.com", ctx.Issuer);
    }

    // Only that client's sector opens a pairwise identifier, so the pseudonym would otherwise be sealed a second time
    [Fact]
    public async Task ATokenNamingAClientNoLongerKnown_IsRefused()
    {
        var jwt = NewJwt(subject: "pseudonym-of-client-gone", issuer: null);
        jwt.Payload.ClientId = "client-gone";
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client-gone"))
            .ReturnsAsync(ClientAbsence.Unknown);
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), TokenWire, It.IsAny<TokenTypePolicy>(), SubjectTokenValidation))
            .ReturnsAsync(jwt);

        var result = await _resolver.ResolveAsync(SingleIssuer.Tenant, Requester, _clientInfoProvider.Object, TokenWire, new Uri(TokenExchangeTokenTypes.AccessToken), CancellationToken.None);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    private JsonWebToken NewJwt(string? subject, string? issuer, string[]? audiences = null)
    {
        var now = _timeProvider.GetUtcNow();
        var jwt = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            // A token issued in a session names it, which is what lets a revocation of that session reach it
            Payload =
            {
                IssuedAt = now,
                ExpiresAt = now.AddHours(1),
                SessionId = "session-1",
                AuthenticationTime = now.AddMinutes(-30),
                AuthContextClassRef = "urn:example:acr:1",
                AuthenticationMethodReferences = ["pwd", "otp"],
            },
        };
        if (issuer is not null) jwt.Payload.Issuer = issuer;
        if (subject is not null) jwt.Payload.Subject = subject;
        if (audiences is not null) jwt.Payload.Audiences = audiences;
        return jwt;
    }
}
