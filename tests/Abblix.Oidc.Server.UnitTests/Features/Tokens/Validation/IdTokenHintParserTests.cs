// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

public class IdTokenHintParserTests
{
    private const string Hint = "hint.jwt";

    private static readonly DateTimeOffset Expiry = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator = new(MockBehavior.Strict);
    private readonly IdTokenHintParser _parser;

    public IdTokenHintParserTests()
    {
        _parser = new IdTokenHintParser(_jwtValidator.Object, Mock.Of<IClientInfoProvider>());
    }

    private void SetupToken(JsonWebToken token)
    {
        Result<JsonWebToken, JwtValidationError> success = token;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), Hint, It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(success);
    }

    private void SetupRefusalOfTheType()
    {
        Result<JsonWebToken, JwtValidationError> refusal =
            new JwtValidationError(JwtError.InvalidTokenType, "a registration access token");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), Hint, TokenTypesArg.Is(JwtTypes.IdTokens), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(refusal);
    }

    private static JsonWebToken IdToken(bool withExpiry = true)
    {
        var token = new JsonWebToken { Payload = { Subject = "user_42" } };
        if (withExpiry)
            token.Payload.ExpiresAt = Expiry;

        return token;
    }

    [Fact]
    public async Task AnIdToken_IsReturned()
    {
        SetupToken(IdToken());

        var result = await _parser.ParseAsync(SingleIssuer.Tenant, null, Hint);

        Assert.True(result.TryGetSuccess(out var idToken));
        Assert.Equal("user_42", idToken.Payload.Subject);
    }

    [Fact]
    public async Task ATokenThatDoesNotValidate_IsRefused()
    {
        Result<JsonWebToken, JwtValidationError> failure =
            new JwtValidationError(JwtError.InvalidToken, "bad signature");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), Hint, It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(failure);

        var result = await _parser.ParseAsync(SingleIssuer.Tenant, null, Hint);

        Assert.True(result.TryGetFailure(out var reason));
        Assert.Contains("invalid token", reason, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 8725 section 3.12: the same key and audience, so the type is what parts it from an ID token.
    [Fact]
    public async Task AnotherKindOfOwnIssuedToken_IsRefused()
    {
        SetupRefusalOfTheType();

        var result = await _parser.ParseAsync(SingleIssuer.Tenant, null, Hint);

        Assert.True(result.TryGetFailure(out _));
    }

    // A signed UserInfo response has no type, the same key and audience; the exp an ID token requires
    // is what parts them (OpenID Connect Core 1.0 sections 2 and 5.3.2).
    [Fact]
    public async Task ATokenWithNoExpirationTime_IsRefused()
    {
        SetupToken(IdToken(withExpiry: false));

        var result = await _parser.ParseAsync(SingleIssuer.Tenant, null, Hint);

        Assert.True(result.TryGetFailure(out var reason));
        Assert.Contains("not an ID Token", reason, StringComparison.Ordinal);
        Assert.Contains("expiration time", reason, StringComparison.Ordinal);
    }

    // Asking the expiry first would tell the sender of a registration access token to add exp, though
    // RFC 7592 section 5 says it SHOULD NOT expire while the client is registered.
    [Fact]
    public async Task ATokenBothOfTheWrongKindAndWithoutAnExpiry_IsRefusedForItsKind()
    {
        SetupRefusalOfTheType();

        var result = await _parser.ParseAsync(SingleIssuer.Tenant, null, Hint);

        Assert.True(result.TryGetFailure(out var reason));
        Assert.DoesNotContain("expiration time", reason, StringComparison.Ordinal);
    }

    // A hint names an end user, not a live credential, and this server need not be in its audience
    // (OpenID Connect Core 1.0 section 3.1.2.1).
    [Fact]
    public async Task TheHintIsValidatedWithoutItsLifetimeOrAudienceOrARequiredExpiry()
    {
        ValidationOptions? asked = null;
        Result<JsonWebToken, JwtValidationError> success = IdToken();

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), Hint, It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Callback((TenantDefinition _, ClientInfo? _, IClientInfoProvider _, string _, TokenTypePolicy _, ValidationOptions options) => asked = options)
            .ReturnsAsync(success);

        await _parser.ParseAsync(SingleIssuer.Tenant, null, Hint);

        Assert.NotNull(asked);
        Assert.False(asked.Value.HasFlag(ValidationOptions.ValidateLifetime));
        Assert.False(asked.Value.HasFlag(ValidationOptions.ValidateAudience));
        Assert.False(asked.Value.HasFlag(ValidationOptions.RequireExpirationTime));

        Assert.True(asked.Value.HasFlag(ValidationOptions.RequireValidIssuer));
        Assert.True(asked.Value.HasFlag(ValidationOptions.RequireValidSignedTokens));
    }
}
