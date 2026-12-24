// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens;

/// <summary>
/// Unit tests for <see cref="LogoutTokenService"/> verifying logout token generation per
/// OpenID Connect Back-Channel Logout 1.0 specification.
/// Tests cover token structure, claims, validation rules, and security requirements.
/// </summary>
public class LogoutTokenServiceTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private const string SubjectId = "user_456";
    private const string SessionId = "session_789";
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string EncodedJwt = "encoded.logout.token";

    private readonly Mock<ISubjectTypeConverter> _subjectTypeConverter;
    private readonly Mock<IClientJwtFormatter> _jwtFormatter;
    private readonly Mock<ITokenIdGenerator> _tokenIdGenerator;
    private readonly LogoutTokenService _service;

    private readonly DateTimeOffset _currentTime;

    public LogoutTokenServiceTests()
    {
        var logger = new Mock<ILogger<LogoutTokenService>>();
        _currentTime = new DateTimeOffset(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

        var timeProvider = new FakeTimeProvider(_currentTime);

        _subjectTypeConverter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        _jwtFormatter = new Mock<IClientJwtFormatter>(MockBehavior.Strict);
        _tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);

        // Setup to return unique ID each time (for uniqueness test)
        var idCounter = 0;
        _tokenIdGenerator.Setup(g => g.GenerateTokenId())
            .Returns(() => $"unique-jwt-id-{++idCounter}");

        _service = new LogoutTokenService(
            logger.Object,
            timeProvider,
            _subjectTypeConverter.Object,
            _jwtFormatter.Object,
            _tokenIdGenerator.Object,
            Options.Create(new OidcOptions()));
    }

    #region JWT Structure Tests

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync generates JWT with correct header.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, logout token must have type "logout+jwt".
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetCorrectJwtHeader()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(JsonWebTokenTypes.LogoutToken, capturedToken!.Header.Type);
        // The default ClientInfo registers RS256 for ID Token signing, and §2.4 signs the logout
        // token in the same manner as the ID Token.
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
    }

    /// <summary>
    /// Back-Channel Logout §2.4: the logout token is signed in the same manner as the ID Token -
    /// by default the client's registered ID Token signing algorithm applies, not a hardcoded RS256.
    /// </summary>
    [Theory]
    [InlineData(SigningAlgorithms.ES256)]
    [InlineData(SigningAlgorithms.PS384)]
    public async Task CreateLogoutTokenAsync_ShouldFallBackToIdTokenAlgorithm(string algorithm)
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = algorithm;
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(algorithm, capturedToken!.Header.Algorithm);
    }

    /// <summary>
    /// The explicit per-client logout token algorithm overrides the §2.4 default coupling with
    /// the ID Token signing algorithm.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ExplicitLogoutAlgorithm_OverridesIdTokenAlgorithm()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.ES256;
        clientInfo.LogoutTokenSignedResponseAlgorithm = SigningAlgorithms.PS512;
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(SigningAlgorithms.PS512, capturedToken!.Header.Algorithm);
    }

    /// <summary>
    /// Back-Channel Logout §2.4: "A Logout Token MUST be signed" and none "MUST NOT be used" -
    /// even when the client legally registered id_token_signed_response_alg=none (allowed for
    /// response types that return no ID Token from the authorization endpoint), the logout token
    /// must fall back to RS256, the algorithm every OIDC client is required to support.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_NoneIdTokenAlgorithm_FallsBackToRs256()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.None;
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken!.Header.Algorithm);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets correct issuer claim.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, issuer must match authorization server issuer.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetIssuerFromLogoutContext()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(Issuer, capturedToken!.Payload.Issuer);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets audience to client ID.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, audience must identify the client.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetAudienceToClientId()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Contains(ClientId, capturedToken!.Payload.Audiences);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync generates unique JwtId for each token.
    /// Per RFC 7519 Section 4.1.7, jti provides unique identifier to prevent replay attacks.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldGenerateUniqueJwtId()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? token1 = null;
        JsonWebToken? token2 = null;

        SetupMocks(clientInfo, logoutContext, token =>
        {
            if (token1 == null) token1 = token;
            else token2 = token;
        });

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(token1);
        Assert.NotNull(token2);
        Assert.NotNull(token1!.Payload.JwtId);
        Assert.NotNull(token2!.Payload.JwtId);
        Assert.NotEqual(token1.Payload.JwtId, token2.Payload.JwtId);
    }

    #endregion

    #region Timestamp Tests

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets IssuedAt to current time.
    /// Per RFC 7519 Section 4.1.6, iat identifies when JWT was issued.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetIssuedAtToCurrentTime()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken!.Payload.IssuedAt);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets NotBefore to current time.
    /// Per RFC 7519 Section 4.1.5, nbf identifies time before which JWT must not be accepted.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetNotBeforeToCurrentTime()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken!.Payload.NotBefore);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets ExpiresAt based on configured expiration.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, logout token should have short lifetime.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetExpiresAtBasedOnConfiguration()
    {
        // Arrange
        var expiresIn = TimeSpan.FromMinutes(10);
        var clientInfo = CreateClientInfo(logoutTokenExpiresIn: expiresIn);
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime + expiresIn, capturedToken!.Payload.ExpiresAt);
    }

    #endregion

    #region Claims Tests

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets subject claim from converted subject ID.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, sub identifies the user being logged out.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetSubjectFromConvertedSubjectId()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(SubjectId, capturedToken!.Payload.Subject);

        _subjectTypeConverter.Verify(c => c.Convert(SubjectId, clientInfo), Times.Once);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync sets session ID claim.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, sid identifies the session being terminated.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetSessionIdClaim()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(SessionId, capturedToken!.Payload.SessionId);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync includes events claim with back-channel logout event.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, events claim is required to identify logout event.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldIncludeBackChannelLogoutEvent()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.True(capturedToken!.Payload.Json.ContainsKey(JwtClaimTypes.Events));

        var events = capturedToken.Payload.Json[JwtClaimTypes.Events] as JsonObject;
        Assert.NotNull(events);
        Assert.True(events!.ContainsKey(LogoutTokenEvents.BackChannelLogout));
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync does NOT include nonce claim.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, nonce is PROHIBITED in logout tokens.
    /// Critical security requirement - prevents token reuse attacks.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldNotIncludeNonceClaim()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Null(capturedToken!.Payload.Nonce);
    }

    #endregion

    #region Validation Tests

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync throws when client has no BackChannelLogout configuration.
    /// Prevents invalid logout token generation for clients without back-channel logout support.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_WithNoBackChannelLogout_ShouldThrowInvalidOperationException()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId);  // No BackChannelLogout
        var logoutContext = CreateLogoutContext();

        // Act & Assert
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);
        });
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync throws when session ID is required but missing.
    /// Per OpenID Connect Back-Channel Logout Section 2.6, some clients require sid claim.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_WithRequiredSessionIdMissing_ShouldThrowInvalidOperationException()
    {
        // Arrange
        var clientInfo = CreateClientInfo(requiresSessionId: true);
        var logoutContext = new LogoutContext(string.Empty, SubjectId, Issuer);  // Empty SessionId

        _subjectTypeConverter
            .Setup(c => c.Convert(SubjectId, clientInfo))
            .Returns(SubjectId);

        // Act & Assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);
        });

        Assert.Contains("requires session id", exception.Message);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync throws when both subject ID and session ID are null/empty.
    /// Per OpenID Connect Back-Channel Logout Section 2.4, at least one of sub or sid must be present.
    /// Critical requirement - logout token must identify what to terminate.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_WithBothSubjectAndSessionIdMissing_ShouldThrowInvalidOperationException()
    {
        // Arrange
        var clientInfo = CreateClientInfo(requiresSessionId: false);
        var logoutContext = new LogoutContext(string.Empty, SubjectId, Issuer);  // Empty SessionId

        _subjectTypeConverter
            .Setup(c => c.Convert(SubjectId, clientInfo))
            .Returns(string.Empty);  // Convert returns empty

        // Act & Assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);
        });

        Assert.Contains("null or empty", exception.Message);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync succeeds with subject ID only (no session ID).
    /// Per OpenID Connect Back-Channel Logout Section 2.4, either sub or sid is sufficient.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_WithOnlySubjectId_ShouldSucceed()
    {
        // Arrange
        var clientInfo = CreateClientInfo(requiresSessionId: false);
        var logoutContext = new LogoutContext(string.Empty, SubjectId, Issuer);  // No SessionId

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.Equal(SubjectId, capturedToken!.Payload.Subject);
        Assert.True(string.IsNullOrEmpty(capturedToken.Payload.SessionId));
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync succeeds with session ID only (no subject ID).
    /// Per OpenID Connect Back-Channel Logout Section 2.4, either sub or sid is sufficient.
    /// Supports scenarios where subject identifier is unavailable but session can be terminated.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_WithOnlySessionId_ShouldSucceed()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = new LogoutContext(SessionId, string.Empty, Issuer);  // No SubjectId

        JsonWebToken? capturedToken = null;

        _subjectTypeConverter
            .Setup(c => c.Convert(string.Empty, clientInfo))
            .Returns(string.Empty);

        _jwtFormatter
            .Setup(f => f.FormatAsync(It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<JsonWebToken, ClientInfo, ClientJwtEncryption>((token, _, _) => capturedToken = token)
            .ReturnsAsync(EncodedJwt);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(capturedToken);
        Assert.True(string.IsNullOrEmpty(capturedToken!.Payload.Subject));
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
    }

    #endregion

    #region Integration Tests

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync returns EncodedJsonWebToken with both token and encoded string.
    /// Tests complete flow from token generation to encoding.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldReturnEncodedJsonWebToken()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        // Act
        var result = await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(result);
        Assert.Same(capturedToken, result.Token);
        Assert.Equal(EncodedJwt, result.EncodedJwt);

        _jwtFormatter.Verify(f => f.FormatAsync(It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()), Times.Once);
    }

    /// <summary>
    /// Verifies that CreateLogoutTokenAsync uses IClientJwtFormatter for token encoding.
    /// Ensures logout token is properly signed and encrypted per client configuration.
    /// </summary>
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldUseClientJwtFormatterForEncoding()
    {
        // Arrange
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? formattedToken = null;
        ClientInfo? formattedClient = null;

        _subjectTypeConverter
            .Setup(c => c.Convert(SubjectId, clientInfo))
            .Returns(SubjectId);

        _jwtFormatter
            .Setup(f => f.FormatAsync(It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .Callback<JsonWebToken, ClientInfo, ClientJwtEncryption>((token, client, _) =>
            {
                formattedToken = token;
                formattedClient = client;
            })
            .ReturnsAsync(EncodedJwt);

        // Act
        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        // Assert
        Assert.NotNull(formattedToken);
        Assert.Same(clientInfo, formattedClient);

        _jwtFormatter.Verify(f => f.FormatAsync(It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()), Times.Once);
    }

    #endregion

    #region Helper Methods

    // Back-Channel Logout 1.0 section 2.4 requires sub or sid, so a URI outside the sector of a pairwise client is told
    // the session alone
    [Theory]
    [InlineData("https://client.example.com/logout", true)]
    [InlineData("http://client.example.com/logout", true)]
    [InlineData("https://elsewhere.example.net/logout", false)]
    public async Task CreateLogoutTokenAsync_ForAPairwiseClient_NamesTheUserOnlyWithinItsSector(
        string logoutUri, bool namesTheUser)
    {
        var clientInfo = CreateClientInfo() with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "client.example.com",
            BackChannelLogout = new BackChannelLogoutOptions(new Uri(logoutUri), true),
        };
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(namesTheUser ? SubjectId : null, capturedToken.Payload.Subject);
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
        _subjectTypeConverter.Verify(
            c => c.Convert(SubjectId, clientInfo), namesTheUser ? Times.Once() : Times.Never());
    }

    // A client of public subject type is told the user wherever it listens
    [Fact]
    public async Task CreateLogoutTokenAsync_ForAPublicClient_NamesTheUserAtAnyUri()
    {
        var clientInfo = CreateClientInfo() with
        {
            SubjectType = SubjectTypes.Public,
            SectorIdentifier = "client.example.com",
            BackChannelLogout = new BackChannelLogoutOptions(new Uri("https://elsewhere.example.net/logout"), true),
        };
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SubjectId, capturedToken.Payload.Subject);
    }

    private static ClientInfo CreateClientInfo(
        bool requiresSessionId = true,
        TimeSpan? logoutTokenExpiresIn = null)
    {
        return new ClientInfo(ClientId)
        {
            BackChannelLogout = new BackChannelLogoutOptions(
                new Uri("https://client.example.com/logout"),
                requiresSessionId)
            {
                LogoutTokenExpiresIn = logoutTokenExpiresIn ?? TimeSpan.FromMinutes(5),
            },
            ClientSecrets = [],
        };
    }

    private static LogoutContext CreateLogoutContext(
        string? sessionId = null,
        string? subjectId = null,
        string? issuer = null)
    {
        return new LogoutContext(
            sessionId ?? SessionId,
            subjectId ?? SubjectId,
            issuer ?? Issuer);
    }

    private void SetupMocks(
        ClientInfo clientInfo,
        LogoutContext logoutContext,
        Action<JsonWebToken> captureToken)
    {
        _subjectTypeConverter
            .Setup(c => c.Convert(logoutContext.SubjectId, clientInfo))
            .Returns(logoutContext.SubjectId);

        _jwtFormatter
            .Setup(f => f.FormatAsync(It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<JsonWebToken, ClientInfo, ClientJwtEncryption>((token, _, _) => captureToken(token))
            .ReturnsAsync(EncodedJwt);
    }

    #endregion

    [Fact]
    public async Task CreateLogoutTokenAsync_RecordsTheTokenByIdAndClient()
    {
        var loggers = new RecordingLoggerFactory();
        var service = new LogoutTokenService(
            loggers.CreateLogger<LogoutTokenService>(),
            new FakeTimeProvider(_currentTime),
            _subjectTypeConverter.Object,
            _jwtFormatter.Object,
            _tokenIdGenerator.Object,
            Options.Create(new OidcOptions()));
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();
        SetupMocks(clientInfo, logoutContext, _ => { });

        await service.CreateLogoutTokenAsync(clientInfo, logoutContext);

        var record = Assert.Single(loggers.Entries);
        Assert.Equal(
            $"The logout token unique-jwt-id-1 was prepared for {clientInfo.ClientId}", record.Message);
        Assert.DoesNotContain(SessionId, record.Message);
    }
}
