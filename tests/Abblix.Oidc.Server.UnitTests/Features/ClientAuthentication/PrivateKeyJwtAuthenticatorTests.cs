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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Common.Configuration;
using System.Globalization;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public partial class PrivateKeyJwtAuthenticatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    private const string ClientId = "test_client_789";
    private const string JwtAssertion = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.test.signature";

    // The tenant's issuer identifier, which RFC 10070 section 4 makes the sole audience a client assertion may carry
    private const string IssuerIdentifier = "https://issuer.example.com";

    private const string TokenEndpoint = IssuerIdentifier + "/connect/token";

    private const string PushedAuthorizationRequestEndpoint = IssuerIdentifier + "/connect/par";

    private const string BackChannelAuthenticationEndpoint = IssuerIdentifier + "/connect/bc-authorize";

    // Within the hour before the expiry every assertion here carries, so none is refused for its age, or past the
    // default lifetime ceiling, whatever day the suite runs
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-31T23:30:00Z", CultureInfo.InvariantCulture);

    public PrivateKeyJwtAuthenticatorTests()
    {
        // Fixture auto-configures license
    }

    [Fact]
    public async Task ValidJwtAssertion_ShouldAuthenticate()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        // A spec-valid client assertion carries a jti (OIDC Core section 9 REQUIRED).
        var validToken = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "valid-jti-assertion",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture));

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(validToken, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);
    }

    // RFC 8725 section 3.11 token confusion: the client signs its own assertions, so even a credential or a security
    // event it signed for another purpose must be refused by its type
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken)]
    [InlineData(JsonWebTokenTypes.LogoutToken)]
    [InlineData(JwtTypes.RefreshToken)]
    [InlineData(JsonWebTokenTypes.VerifiableCredential)]
    [InlineData(JsonWebTokenTypes.SecurityEvent)]
    public async Task AnotherKindPresentedAsAssertion_ShouldReturnNull(string tokenType)
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "valid-jti-assertion",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        token.Header.Type = tokenType;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    // RFC 10070 section 4 allows a more specific explicit type and calls refusing a JWT without one NOT RECOMMENDED,
    // so an absent, generic or unfamiliar type passes
    [Theory]
    [InlineData(null)]
    [InlineData(JsonWebTokenTypes.Jwt)]
    [InlineData(JsonWebTokenTypes.ClientAuthentication)]
    [InlineData("something-a-profile-defined+jwt")]
    public async Task APermittedOrUnfamiliarType_ShouldAuthenticate(string? tokenType)
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, $"valid-jti-{tokenType ?? "none"}",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        token.Header.Type = tokenType;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task MissingClientAssertionType_ShouldReturnNull()
    {
        var (authenticator, _) = CreateAuthenticator();
        var request = new ClientRequest
        {
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task MissingClientAssertion_ShouldReturnNull()
    {
        var (authenticator, _) = CreateAuthenticator();
        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WrongClientAssertionType_ShouldReturnNull()
    {
        var (authenticator, _) = CreateAuthenticator();
        var request = new ClientRequest
        {
            ClientAssertionType = "unsupported_type",
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task InvalidJwt_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid signature"));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task MismatchedIssuerAndSubject_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var invalidToken = CreateValidJwtToken("different_issuer", ClientId);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(invalidToken, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task MissingIssuerClaim_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var tokenWithoutIssuer = CreateValidJwtToken(null, ClientId);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(tokenWithoutIssuer, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task MissingSubjectClaim_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var tokenWithoutSubject = CreateValidJwtToken(ClientId, null);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(tokenWithoutSubject, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WrongAuthenticationMethod_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        clientInfo.TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost;

        var validToken = CreateValidJwtToken(ClientId, ClientId);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(validToken, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ValidJwtWithJtiAndExp_ShouldRecordInReplayCache()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var jti = "unique_jwt_id_123";
        var expiresAt = DateTimeOffset.Parse(
            "2027-01-01T00:05:00Z", System.Globalization.CultureInfo.InvariantCulture);

        var validToken = CreateValidJwtTokenWithJtiAndExp(ClientId, ClientId, jti, expiresAt);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(validToken, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.True(result.TryGetSuccess(out _));
        mocks.ReplayCache.Verify(
            r => r.TryReserveAsync(
                It.Is<string>(id => id == SingleUseTokenKey.ClientAssertion(ClientId, jti)),
                It.Is<DateTimeOffset>(exp =>
                    Math.Abs((exp - expiresAt).TotalSeconds) < 1)),
            Times.Once);
    }

    [Fact]
    public async Task ReplayedAssertion_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var validToken = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "replayed-jti",
            DateTimeOffset.Parse("2027-01-01T00:05:00Z", System.Globalization.CultureInfo.InvariantCulture));

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(validToken, clientInfo));

        mocks.ReplayCache
            .Setup(r => r.TryReserveAsync(SingleUseTokenKey.ClientAssertion(ClientId, "replayed-jti"), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(false);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    // OpenID Connect Core 1.0 section 9 makes jti REQUIRED: without it the assertion is replayable until it expires
    [Fact]
    public async Task AssertionWithoutJti_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var tokenWithoutJti = CreateValidJwtToken(ClientId, ClientId);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(tokenWithoutJti, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
        mocks.ReplayCache.Verify(
            r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    // RFC 7523 section 3 makes exp REQUIRED; without it the replay entry has no lifetime and the assertion no end
    [Fact]
    public async Task AssertionWithoutExp_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreateClientInfo(ClientId);
        var tokenWithoutExp = CreateValidJwtTokenWithJti(ClientId, ClientId, "jti-without-exp");

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(tokenWithoutExp, clientInfo));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task EmptyClientAssertion_ShouldReturnNull()
    {
        var (authenticator, _) = CreateAuthenticator();
        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = string.Empty
        };

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldReturnPrivateKeyJwt()
    {
        var (authenticator, _) = CreateAuthenticator();

        var methods = authenticator.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Single(methods);
        Assert.Equal(ClientAuthenticationMethods.PrivateKeyJwt, methods[0]);
    }


    // RFC 10070 section 4 rejects an assertion without the issuer as its sole audience, under any profile: one naming
    // another recipient as well was minted for it and could be replayed here
    [Theory]
    [MemberData(nameof(AudiencesOtherThanTheIssuerAlone))]
    public async Task AssertionAudienceIsNotTheIssuerAlone_ShouldReturnNull(
        ClientSecurityProfile profile, string[] audiences)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var clientInfo = CreateClientInfo(ClientId);
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "audience-not-the-issuer-alone",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Audiences = audiences;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(profile), new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.False(result.TryGetSuccess(out _));
        AssertRefusedForItsAudience(mocks);
    }

    public static TheoryData<ClientSecurityProfile, string[]> AudiencesOtherThanTheIssuerAlone()
    {
        var data = new TheoryData<ClientSecurityProfile, string[]>();
        foreach (var profile in new[] { ClientSecurityProfile.None, ClientSecurityProfile.Fapi2 })
        {
            data.Add(profile, [IssuerIdentifier + "/connect/token"]);
            data.Add(profile, ["https://another-issuer.example.com"]);
            data.Add(profile, [IssuerIdentifier, "https://another.example.com"]);
            data.Add(profile, [IssuerIdentifier + "/"]);
        }

        return data;
    }

    // OpenID Connect Core 1.0 draft 36 section 9 forbids a single-element array, so it needs AllowArray; FAPI 2.0
    // section 5.3.2.1 accepts the issuer only as a string, and a client's profile only tightens the tenant's
    [Theory]
    [InlineData(ClientSecurityProfile.None, null, ClientAssertionAudiences.Issuer, false)]
    [InlineData(ClientSecurityProfile.None, null, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray, true)]
    [InlineData(ClientSecurityProfile.Fapi2, null, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray, false)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray, false)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientSecurityProfile.None, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray, false)]
    public async Task AssertionAudienceAsAnArrayOfTheIssuer_IsAcceptedFromAClientAllowedArraysOutsideFapi2Only(
        ClientSecurityProfile profile,
        ClientSecurityProfile? clientProfile,
        ClientAssertionAudiences audiences,
        bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var clientInfo = CreateClientInfo(ClientId);
        clientInfo.SecurityProfile = clientProfile;
        clientInfo.ClientAssertionAudiences = audiences;
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "audience-as-an-array",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = new JsonArray(IssuerIdentifier);

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(profile), new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    public async Task AssertionAudienceIsTheIssuerAlone_ShouldAuthenticate(ClientSecurityProfile profile)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var clientInfo = CreateClientInfo(ClientId);
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "audience-is-the-issuer",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(profile), new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.True(result.TryGetSuccess(out _));
    }

    // RFC 7523 section 3 lets an array hold other audiences, strings only; an unset set reads as the issuer alone
    [Theory]
    [MemberData(nameof(AudiencesUnderTheClientsSet))]
    public async Task AssertionAudience_IsAcceptedOnlyInTheFormsTheClientsSetOpens(
        ClientAssertionAudiences audiences, JsonNode audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var clientInfo = CreateClientInfo(ClientId);
        clientInfo.ClientAssertionAudiences = audiences;
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "token-endpoint-audience",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience.DeepClone();

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var result = await authenticator.TryAuthenticateClientAsync(TenantAt(ClientSecurityProfile.None), new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    public static TheoryData<ClientAssertionAudiences, JsonNode, bool> AudiencesUnderTheClientsSet()
    {
        const ClientAssertionAudiences issuer = ClientAssertionAudiences.Issuer;
        const ClientAssertionAudiences withTokenEndpoint = issuer | ClientAssertionAudiences.TokenEndpoint;
        const ClientAssertionAudiences withArray = issuer | ClientAssertionAudiences.AllowArray;
        const ClientAssertionAudiences withBoth = withTokenEndpoint | ClientAssertionAudiences.AllowArray;
        const string another = "https://another.example.com";

        return new TheoryData<ClientAssertionAudiences, JsonNode, bool>
        {
            { issuer, JsonValue.Create(TokenEndpoint), false },
            { issuer, new JsonArray(IssuerIdentifier, another), false },
            { withTokenEndpoint, JsonValue.Create(TokenEndpoint), true },
            { withTokenEndpoint, JsonValue.Create(IssuerIdentifier), true },
            { withTokenEndpoint, new JsonArray(TokenEndpoint), false },
            { withTokenEndpoint, new JsonArray(IssuerIdentifier, TokenEndpoint), false },
            { withTokenEndpoint, JsonValue.Create(PushedAuthorizationRequestEndpoint), false },
            { withArray, new JsonArray(another, IssuerIdentifier), true },
            { withArray, new JsonArray(another, TokenEndpoint), false },
            { withArray, new JsonArray(IssuerIdentifier, 42), false },
            { withArray, new JsonArray(another), false },
            { withArray, new JsonArray(), false },
            { withBoth, new JsonArray(TokenEndpoint), true },
            { withBoth, new JsonArray(another, TokenEndpoint), true },
            { withBoth, new JsonArray(another, PushedAuthorizationRequestEndpoint), false },
            { ClientAssertionAudiences.TokenEndpoint, JsonValue.Create(IssuerIdentifier), false },
            { ClientAssertionAudiences.TokenEndpoint, JsonValue.Create(TokenEndpoint), true },
            { default, JsonValue.Create(IssuerIdentifier), true },
            { default, new JsonArray(IssuerIdentifier), false },
            { default, JsonValue.Create(TokenEndpoint), false },
        };
    }

    // The token endpoint is matched on the issuer's host, not the request's, or an assertion minted for another server
    // under the same path would pass once the request named that host
    [Theory]
    [InlineData("https://other-as.example/connect/token", false)]
    [InlineData(TokenEndpoint, true)]
    public async Task TokenEndpointAudience_IsTheIssuersHostNotTheRequests(string audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator(new Uri("https://other-as.example/connect/token"));
        var result = await AuthenticateFlaggedClient(authenticator, mocks, ClientSecurityProfile.None, audience);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    // Accepted on the normalized authority discovery advertises and as the issuer writes it, compared as written
    [Theory]
    [InlineData("https://issuer.example.com/connect/token", true)]
    [InlineData("https://ISSUER.example.com:443/connect/token", true)]
    [InlineData("https://issuer.example.com:443/connect/token", false)]
    [InlineData("https://other-as.example/connect/token", false)]
    public async Task TokenEndpointAudience_IsAcceptedOnTheIssuersAuthorityEitherWayItIsWritten(string audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint,
        };
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "normalized-authority",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var tenant = new TestIssuer { Issuer = new Uri("https://ISSUER.example.com:443") }.ToTenant();
        var result = await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    // The resolved endpoint already carries the tenant's path, so the as-written spelling adds the authority alone
    [Theory]
    [InlineData("https://ISSUER.example.com:443/tenants/acme/connect/token", true)]
    [InlineData("https://issuer.example.com/tenants/acme/connect/token", true)]
    [InlineData("https://ISSUER.example.com:443/tenants/acme/tenants/acme/connect/token", false)]
    public async Task TokenEndpointAudience_ForATenantUnderAPath_NamesThePathOnce(string audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator(new Uri("https://issuer.example.com/tenants/acme/connect/token"));
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint,
        };
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "tenant-under-a-path",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var tenant = new TestIssuer { Issuer = new Uri("https://ISSUER.example.com:443/tenants/acme") }.ToTenant();
        var result = await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    // RFC 8705 section 5 has a client on mutual TLS use the alias, so it names that alias as the token endpoint URL
    [Theory]
    [MemberData(nameof(MtlsAliasAudiences))]
    public async Task TokenEndpointAudience_OnTheMtlsAlias_IsAcceptedWhereTheTokenEndpointIs(
        ClientAssertionAudiences audiences, ClientSecurityProfile profile, string audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = audiences,
        };
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "mtls-alias",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var tenant = new TestIssuer
        {
            Issuer = new Uri(IssuerIdentifier),
            DefaultSecurityProfile = profile,
            MtlsBaseUri = new Uri(MtlsBaseUriAsWritten),
        }.ToTenant();
        var result = await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    // CIBA Core 1.0 section 7.1 has the server accept this URL; RFC 10070 section 4 wants the issuer alone, so it
    // takes an explicit grant
    [Theory]
    [MemberData(nameof(BackChannelAuthenticationEndpointAudiences))]
    public async Task BackChannelAuthenticationEndpointAudience_IsAcceptedOnlyForAClientGrantedIt(
        ClientAssertionAudiences audiences, ClientSecurityProfile profile, bool mapped, JsonNode audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator(
            new Uri(TokenEndpoint), backChannelAuthenticationMapped: mapped);
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = audiences,
        };
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "backchannel-authentication-endpoint",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var tenant = new TestIssuer
        {
            Issuer = new Uri(IssuerIdentifier),
            DefaultSecurityProfile = profile,
            MtlsBaseUri = new Uri(MtlsBaseUriAsWritten),
        }.ToTenant();
        var result = await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    public static TheoryData<ClientAssertionAudiences, ClientSecurityProfile, bool, JsonNode, bool>
        BackChannelAuthenticationEndpointAudiences()
    {
        const ClientAssertionAudiences issuer = ClientAssertionAudiences.Issuer;
        const ClientAssertionAudiences withTokenEndpoint = issuer | ClientAssertionAudiences.TokenEndpoint;
        const ClientAssertionAudiences withBackChannel =
            issuer | ClientAssertionAudiences.BackChannelAuthenticationEndpoint;
        const ClientAssertionAudiences withBackChannelAndArray = withBackChannel | ClientAssertionAudiences.AllowArray;
        const ClientSecurityProfile none = ClientSecurityProfile.None;
        const string another = "https://another.example.com";
        const string mtlsBackChannel = "https://mtls.example.com/connect/bc-authorize";

        return new()
        {
            { withBackChannel, none, true, JsonValue.Create(BackChannelAuthenticationEndpoint), true },
            { withBackChannel, none, true, JsonValue.Create("https://ISSUER.example.com/connect/bc-authorize"), false },
            { withBackChannel, none, true, JsonValue.Create(mtlsBackChannel), true },
            { withBackChannel, none, true, JsonValue.Create(MtlsBaseUriAsWritten + "/connect/bc-authorize"), true },
            { withBackChannel, none, true, JsonValue.Create("https://other-as.example/connect/bc-authorize"), false },
            { withBackChannel, none, true, JsonValue.Create(IssuerIdentifier), true },
            { withBackChannel, none, true, JsonValue.Create(TokenEndpoint), false },
            { withBackChannel, none, true, new JsonArray(BackChannelAuthenticationEndpoint), false },
            { withBackChannelAndArray, none, true, new JsonArray(another, BackChannelAuthenticationEndpoint), true },
            { issuer, none, true, JsonValue.Create(BackChannelAuthenticationEndpoint), false },
            { withTokenEndpoint, none, true, JsonValue.Create(BackChannelAuthenticationEndpoint), false },
            { withBackChannel, ClientSecurityProfile.Fapi2, true, JsonValue.Create(BackChannelAuthenticationEndpoint), false },
            { withBackChannel, none, false, JsonValue.Create(BackChannelAuthenticationEndpoint), false },
        };
    }

    // For clients written to RFC 9126 section 2, whose audience RFC 10070 section 5 replaced with the issuer
    [Theory]
    [MemberData(nameof(PushedAuthorizationRequestEndpointAudiences))]
    public async Task PushedAuthorizationRequestEndpointAudience_IsAcceptedOnlyForAClientGrantedIt(
        ClientAssertionAudiences audiences, ClientSecurityProfile profile, bool mapped, JsonNode audience, bool accepted)
    {
        var (authenticator, mocks) = CreateAuthenticator(
            new Uri(TokenEndpoint), pushedAuthorizationRequestMapped: mapped);
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = audiences,
        };
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "pushed-authorization-request-endpoint",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        var tenant = new TestIssuer
        {
            Issuer = new Uri(IssuerIdentifier),
            DefaultSecurityProfile = profile,
            MtlsBaseUri = new Uri(MtlsBaseUriAsWritten),
        }.ToTenant();
        var result = await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertRefusedForItsAudience(mocks);
    }

    public static TheoryData<ClientAssertionAudiences, ClientSecurityProfile, bool, JsonNode, bool>
        PushedAuthorizationRequestEndpointAudiences()
    {
        const ClientAssertionAudiences issuer = ClientAssertionAudiences.Issuer;
        const ClientAssertionAudiences withTokenEndpoint = issuer | ClientAssertionAudiences.TokenEndpoint;
        const ClientAssertionAudiences withBackChannel =
            issuer | ClientAssertionAudiences.BackChannelAuthenticationEndpoint;
        const ClientAssertionAudiences withPushed =
            issuer | ClientAssertionAudiences.PushedAuthorizationRequestEndpoint;
        const ClientAssertionAudiences withPushedAndArray = withPushed | ClientAssertionAudiences.AllowArray;
        const ClientSecurityProfile none = ClientSecurityProfile.None;
        const string another = "https://another.example.com";
        const string mtlsPushed = "https://mtls.example.com/connect/par";

        return new()
        {
            { withPushed, none, true, JsonValue.Create(PushedAuthorizationRequestEndpoint), true },
            { withPushed, none, true, JsonValue.Create("https://ISSUER.example.com/connect/par"), false },
            { withPushed, none, true, JsonValue.Create(mtlsPushed), true },
            { withPushed, none, true, JsonValue.Create(MtlsBaseUriAsWritten + "/connect/par"), true },
            { withPushed, none, true, JsonValue.Create("https://other-as.example/connect/par"), false },
            { withPushed, none, true, JsonValue.Create(IssuerIdentifier), true },
            { withPushed, none, true, JsonValue.Create(TokenEndpoint), false },
            { withPushed, none, true, JsonValue.Create(BackChannelAuthenticationEndpoint), false },
            { withPushed, none, true, new JsonArray(PushedAuthorizationRequestEndpoint), false },
            { withPushedAndArray, none, true, new JsonArray(another, PushedAuthorizationRequestEndpoint), true },
            { issuer, none, true, JsonValue.Create(PushedAuthorizationRequestEndpoint), false },
            { withTokenEndpoint, none, true, JsonValue.Create(PushedAuthorizationRequestEndpoint), false },
            { withBackChannel, none, true, JsonValue.Create(PushedAuthorizationRequestEndpoint), false },
            { withPushed, ClientSecurityProfile.Fapi2, true, JsonValue.Create(PushedAuthorizationRequestEndpoint), false },
            { withPushed, ClientSecurityProfile.Fapi1Advanced, true, JsonValue.Create(PushedAuthorizationRequestEndpoint), true },
            { withPushed, none, false, JsonValue.Create(PushedAuthorizationRequestEndpoint), false },
        };
    }

    private const string MtlsBaseUriAsWritten = "https://MTLS.example.com:443";
    private const string MtlsTokenEndpoint = "https://mtls.example.com/connect/token";

    public static TheoryData<ClientAssertionAudiences, ClientSecurityProfile, string, bool> MtlsAliasAudiences()
    {
        const ClientAssertionAudiences issuer = ClientAssertionAudiences.Issuer;
        const ClientAssertionAudiences withTokenEndpoint = issuer | ClientAssertionAudiences.TokenEndpoint;
        const ClientSecurityProfile none = ClientSecurityProfile.None;

        return new()
        {
            { withTokenEndpoint, none, MtlsTokenEndpoint, true },
            { withTokenEndpoint, none, MtlsBaseUriAsWritten + "/connect/token", true },
            { withTokenEndpoint, none, TokenEndpoint, true },
            { withTokenEndpoint, none, "https://mtls.example.com:443/connect/token", false },
            { withTokenEndpoint, none, "https://other-mtls.example/connect/token", false },
            { withTokenEndpoint, none, MtlsBaseUriAsWritten, false },
            { issuer, none, MtlsTokenEndpoint, false },
            { withTokenEndpoint, ClientSecurityProfile.Fapi2, MtlsTokenEndpoint, false },
        };
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TokenEndpointAudience_IsRefusedUnderFapi2EvenForAFlaggedClient(bool inAnArray)
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var result = inAnArray
            ? await AuthenticateFlaggedClient(
                authenticator,
                mocks,
                ClientSecurityProfile.Fapi2,
                new JsonArray(TokenEndpoint),
                ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint | ClientAssertionAudiences.AllowArray)
            : await AuthenticateFlaggedClient(authenticator, mocks, ClientSecurityProfile.Fapi2, TokenEndpoint);

        Assert.False((result).TryGetSuccess(out _));
        AssertRefusedForItsAudience(mocks);
        mocks.ReplayCache.Verify(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()), Times.Never);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TokenEndpointAudience_IsRefusedWhereNothingResolvesTheEndpoint(bool resolverRegistered)
    {
        var (authenticator, mocks) = CreateAuthenticator(tokenEndpoint: null, resolverRegistered);
        var result = await AuthenticateFlaggedClient(authenticator, mocks, ClientSecurityProfile.None, TokenEndpoint);

        Assert.False((result).TryGetSuccess(out _));
        AssertRefusedForItsAudience(mocks);
    }

    private async Task<Result<ClientInfo, OidcError>> AuthenticateFlaggedClient(
        PrivateKeyJwtAuthenticator authenticator,
        Mocks mocks,
        ClientSecurityProfile profile,
        JsonNode audience,
        ClientAssertionAudiences audiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint)
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = audiences,
        };
        var token = CreateValidJwtTokenWithJtiAndExp(
            ClientId, ClientId, "flagged-client",
            DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture));
        token.Payload.Json[JwtClaimTypes.Audience] = audience;

        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), JwtAssertion, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        return await authenticator.TryAuthenticateClientAsync(TenantAt(profile), new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, Clients);
    }

    // Pins the refusal to the audience check, so a row cannot pass on a refusal it was not written for
    private static void AssertRefusedForItsAudience(Mocks mocks)
        => mocks.Logger.Verify(
            l => l.Log(
                LogLevel.Warning,
                It.Is<EventId>(e => e.Id == LogEvents.ClientAuth.JwtAssertionAuthenticatorBase.AudienceIsNotOneTheClientMayName),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);

    private static TenantDefinition TenantAt(ClientSecurityProfile profile)
        => new TestIssuer { Issuer = new Uri(IssuerIdentifier), DefaultSecurityProfile = profile }.ToTenant();

    private (PrivateKeyJwtAuthenticator authenticator, Mocks mocks) CreateAuthenticator()
        => CreateAuthenticator(new Uri(TokenEndpoint));

    private (PrivateKeyJwtAuthenticator authenticator, Mocks mocks) CreateAuthenticator(
        Uri? tokenEndpoint,
        bool resolverRegistered = true,
        bool backChannelAuthenticationMapped = true,
        bool pushedAuthorizationRequestMapped = true,
        TimeSpan? clientAssertionMaxLifetime = null)
    {
        var logger = new Mock<ILogger<PrivateKeyJwtAuthenticator>>();
        logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        var replayCache = new Mock<IReplayCache>(MockBehavior.Strict);
        var clientJwtValidator = new Mock<IClientJwtValidator>(MockBehavior.Strict);

        replayCache
            .Setup(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var endpointResolver = new Mock<IOidcEndpointResolver>();
        endpointResolver.Setup(r => r.Resolve(OidcEndpoints.Token)).Returns(tokenEndpoint);
        endpointResolver.Setup(r => r.Resolve(OidcEndpoints.PushedAuthorizationRequest))
            .Returns(pushedAuthorizationRequestMapped ? new Uri(PushedAuthorizationRequestEndpoint) : null);
        endpointResolver.Setup(r => r.Resolve(OidcEndpoints.BackChannelAuthentication))
            .Returns(backChannelAuthenticationMapped ? new Uri(BackChannelAuthenticationEndpoint) : null);

        var services = new ServiceCollection();
        services.AddScoped<IClientJwtValidator>(_ => clientJwtValidator.Object);
        services.AddSingleton(Mock.Of<IJsonWebTokenValidator>(
            validator => validator.SigningAlgorithmsSupported == ValidatorSigningAlgorithms));
        if (resolverRegistered)
            services.AddScoped<IOidcEndpointResolver>(_ => endpointResolver.Object);
        var serviceProvider = services.BuildServiceProvider(validateScopes: true);

        var authenticator = new PrivateKeyJwtAuthenticator(
            logger.Object,
            replayCache.Object,
            serviceProvider,
            new FakeTimeProvider(Now),
            clientAssertionMaxLifetime is { } ceiling
                ? Mock.Of<IOptionsMonitor<OidcOptions>>(m => m.CurrentValue == new OidcOptions { ClientAssertionMaxLifetime = ceiling })
                : DefaultOidcOptions.Monitor());

        var mocks = new Mocks
        {
            Logger = logger,
            ReplayCache = replayCache,
            ClientJwtValidator = clientJwtValidator,
        };

        return (authenticator, mocks);
    }

    private ClientInfo CreateClientInfo(string clientId)
    {
        return new ClientInfo(clientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt
        };
    }

    private JsonWebToken CreateValidJwtToken(string? issuer, string? subject)
    {
        var payloadJson = new JsonObject { [JwtClaimTypes.Audience] = IssuerIdentifier };
        if (issuer != null)
            payloadJson[JwtClaimTypes.Issuer] = issuer;
        if (subject != null)
            payloadJson[JwtClaimTypes.Subject] = subject;

        var headerJson = new JsonObject
        {
            [JwtClaimTypes.Algorithm] = "RS256",
            [JwtClaimTypes.Type] = "JWT"
        };

        return new JsonWebToken
        {
            Header = new JsonWebTokenHeader(headerJson),
            Payload = new JsonWebTokenPayload(payloadJson)
        };
    }

    private JsonWebToken CreateValidJwtTokenWithJti(string issuer, string subject, string jwtId)
    {
        var payloadJson = new JsonObject
        {
            [JwtClaimTypes.Issuer] = issuer,
            [JwtClaimTypes.Subject] = subject,
            [JwtClaimTypes.JwtId] = jwtId
        };

        var headerJson = new JsonObject
        {
            [JwtClaimTypes.Algorithm] = "RS256",
            [JwtClaimTypes.Type] = "JWT"
        };

        return new JsonWebToken
        {
            Header = new JsonWebTokenHeader(headerJson),
            Payload = new JsonWebTokenPayload(payloadJson)
        };
    }

    private JsonWebToken CreateValidJwtTokenWithJtiAndExp(
        string issuer,
        string subject,
        string jwtId,
        DateTimeOffset expiresAt)
    {
        var payloadJson = new JsonObject
        {
            [JwtClaimTypes.Issuer] = issuer,
            [JwtClaimTypes.Subject] = subject,
            [JwtClaimTypes.Audience] = IssuerIdentifier,
            [JwtClaimTypes.JwtId] = jwtId,
            [JwtClaimTypes.ExpiresAt] = expiresAt.ToUnixTimeSeconds()
        };

        var headerJson = new JsonObject
        {
            [JwtClaimTypes.Algorithm] = "RS256",
            [JwtClaimTypes.Type] = "JWT"
        };

        return new JsonWebToken
        {
            Header = new JsonWebTokenHeader(headerJson),
            Payload = new JsonWebTokenPayload(payloadJson)
        };
    }

    private sealed class Mocks
    {
        public Mock<ILogger<PrivateKeyJwtAuthenticator>> Logger { get; init; } = null!;
        public Mock<IReplayCache> ReplayCache { get; init; } = null!;
        public Mock<IClientJwtValidator> ClientJwtValidator { get; init; } = null!;
    }

    // Holds a shared-secret algorithm and none, so the test sees both dropped
    private static readonly string[] ValidatorSigningAlgorithms =
    [
        SigningAlgorithms.RS256, SigningAlgorithms.ES256, SigningAlgorithms.PS256, SigningAlgorithms.HS256,
        SigningAlgorithms.None,
    ];

    [Fact]
    public async Task TheValidatorIsHandedTheAsymmetricAlgorithmsAlone()
    {
        var (authenticator, mocks) = CreateAuthenticator();
        System.Collections.Generic.IReadOnlySet<string>? handed = null;
        mocks.ClientJwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched,
                null,
                Clients,
                JwtAssertion,
                It.IsAny<TokenTypePolicy>(),
                It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(),
                It.IsAny<ValidationOptions>()))
            .Callback((TenantDefinition _, ClientInfo? _, IClientInfoProvider _, string _, TokenTypePolicy _,
                System.Collections.Generic.IReadOnlySet<string>? algorithms, ValidationOptions _) => handed = algorithms)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));

        await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest { ClientAssertionType = ClientAssertionTypes.JwtBearer, ClientAssertion = JwtAssertion },
            Clients);

        Assert.Equal(
            [SigningAlgorithms.ES256, SigningAlgorithms.PS256, SigningAlgorithms.RS256],
            handed.NotNull(nameof(handed)).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task AnAssertionTypeWithoutAnAssertion_PresentsNoCredential()
    {
        var (authenticator, _) = CreateAuthenticator();

        var result = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest { ClientId = ClientId, ClientAssertionType = ClientAssertionTypes.JwtBearer },
            Clients);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task TheAssertion_DecidesWhetherACredentialWasPresented()
    {
        var (authenticator, _) = CreateAuthenticator();

        var none = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = ClientId }, Clients);
        var otherType = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest { ClientAssertionType = "urn:example:other", ClientAssertion = "assertion" },
            Clients);

        Assert.IsType<UnauthenticatedCallerError>(none.GetFailure());
        Assert.IsNotType<UnauthenticatedCallerError>(otherType.GetFailure());
    }
}
