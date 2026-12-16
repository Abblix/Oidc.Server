// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens;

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

        var idCounter = 0;
        _tokenIdGenerator.Setup(g => g.GenerateTokenId())
            .Returns(() => $"unique-jwt-id-{++idCounter}");

        _service = new LogoutTokenService(
            logger.Object,
            timeProvider,
            _subjectTypeConverter.Object,
            _jwtFormatter.Object,
            _tokenIdGenerator.Object);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_RecordsTheTokenByIdAndClient()
    {
        var loggers = new RecordingLoggerFactory();
        var service = new LogoutTokenService(
            loggers.CreateLogger<LogoutTokenService>(),
            new FakeTimeProvider(_currentTime),
            _subjectTypeConverter.Object,
            _jwtFormatter.Object,
            _tokenIdGenerator.Object);
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();
        SetupMocks(clientInfo, logoutContext, _ => { });

        await service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var record = Assert.Single(loggers.Entries);
        Assert.Equal("unique-jwt-id-1", record.Value("JwtId")?.ToString());
        Assert.Equal(clientInfo.ClientId, record.Value("ClientId"));
        Assert.DoesNotContain(SessionId, record.Message);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetCorrectJwtHeader()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(JsonWebTokenTypes.LogoutToken, capturedToken.Header.Type);
        // The default ClientInfo registers RS256 for ID Token signing, and section 2.4 signs the logout
        // token in the same manner as the ID Token.
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
    }

    [Theory]
    [InlineData(SigningAlgorithms.ES256)]
    [InlineData(SigningAlgorithms.PS384)]
    public async Task CreateLogoutTokenAsync_ShouldFallBackToIdTokenAlgorithm(string algorithm)
    {
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = algorithm;
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(algorithm, capturedToken.Header.Algorithm);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ExplicitLogoutAlgorithm_OverridesIdTokenAlgorithm()
    {
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.ES256;
        clientInfo.LogoutTokenSignedResponseAlgorithm = SigningAlgorithms.PS512;
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SigningAlgorithms.PS512, capturedToken.Header.Algorithm);
    }

    // Back-Channel Logout section 2.4: a logout token "MUST be signed" and none "MUST NOT be used".
    [Fact]
    public async Task CreateLogoutTokenAsync_NoneIdTokenAlgorithm_FallsBackToRs256()
    {
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.None;
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetIssuerFromLogoutContext()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(Issuer, capturedToken.Payload.Issuer);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetAudienceToClientId()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Contains(ClientId, capturedToken.Payload.Audiences);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldGenerateUniqueJwtId()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? token1 = null;
        JsonWebToken? token2 = null;

        SetupMocks(clientInfo, logoutContext, token =>
        {
            if (token1 == null) token1 = token;
            else token2 = token;
        });

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);
        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(token1);
        Assert.NotNull(token2);
        Assert.NotNull(token1.Payload.JwtId);
        Assert.NotNull(token2.Payload.JwtId);
        Assert.NotEqual(token1.Payload.JwtId, token2.Payload.JwtId);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetIssuedAtToCurrentTime()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken.Payload.IssuedAt);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetNotBeforeToCurrentTime()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken.Payload.NotBefore);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetExpiresAtBasedOnConfiguration()
    {
        var expiresIn = TimeSpan.FromMinutes(10);
        var clientInfo = CreateClientInfo(logoutTokenExpiresIn: expiresIn);
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime + expiresIn, capturedToken.Payload.ExpiresAt);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetSubjectFromConvertedSubjectId()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SubjectId, capturedToken.Payload.Subject);

        _subjectTypeConverter.Verify(c => c.Convert(TestTenant.Matched, SubjectId, clientInfo), Times.Once);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldSetSessionIdClaim()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
    }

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

        var result = await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.True(result.TryGetSuccess(out _));
        Assert.NotNull(capturedToken);
        Assert.Equal(namesTheUser ? SubjectId : null, capturedToken.Payload.Subject);
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
        _subjectTypeConverter.Verify(
            c => c.Convert(TestTenant.Matched, SubjectId, clientInfo), namesTheUser ? Times.Once() : Times.Never());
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

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SubjectId, capturedToken.Payload.Subject);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldIncludeBackChannelLogoutEvent()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.True(capturedToken.Payload.Json.ContainsKey(IanaClaimTypes.Events));

        var events = capturedToken.Payload.Json[IanaClaimTypes.Events] as JsonObject;
        Assert.NotNull(events);
        Assert.True(events.ContainsKey(LogoutTokenEvents.BackChannelLogout));
    }

    // Back-Channel Logout section 2.4 prohibits nonce in a logout token.
    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldNotIncludeNonceClaim()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Null(capturedToken.Payload.Nonce);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_WithNoBackChannelLogout_ShouldThrowInvalidOperationException()
    {
        var clientInfo = new ClientInfo(ClientId);
        var logoutContext = CreateLogoutContext();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);
        });
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_WithRequiredSessionIdMissing_ShouldThrowInvalidOperationException()
    {
        var clientInfo = CreateClientInfo(requiresSessionId: true);
        var logoutContext = new LogoutContext(string.Empty, SubjectId, Issuer);

        _subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, SubjectId, clientInfo))
            .Returns(SubjectId);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);
        });

        Assert.Contains("requires session id", exception.Message);
    }

    // Back-Channel Logout section 2.4 requires sub or sid.
    [Fact]
    public async Task CreateLogoutTokenAsync_WithBothSubjectAndSessionIdMissing_ShouldThrowInvalidOperationException()
    {
        var clientInfo = CreateClientInfo(requiresSessionId: false);
        var logoutContext = new LogoutContext(string.Empty, SubjectId, Issuer);

        _subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, SubjectId, clientInfo))
            .Returns(string.Empty);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);
        });

        Assert.Contains("null or empty", exception.Message);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_WithOnlySubjectId_ShouldSucceed()
    {
        var clientInfo = CreateClientInfo(requiresSessionId: false);
        var logoutContext = new LogoutContext(string.Empty, SubjectId, Issuer);

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.Equal(SubjectId, capturedToken.Payload.Subject);
        Assert.True(string.IsNullOrEmpty(capturedToken.Payload.SessionId));
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_WithOnlySessionId_ShouldSucceed()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = new LogoutContext(SessionId, string.Empty, Issuer);

        JsonWebToken? capturedToken = null;

        _subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, string.Empty, clientInfo))
            .Returns(string.Empty);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, _, _) => capturedToken = token)
            .ReturnsAsync(EncodedJwt);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(capturedToken);
        Assert.True(string.IsNullOrEmpty(capturedToken.Payload.Subject));
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldReturnEncodedJsonWebToken()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? capturedToken = null;
        SetupMocks(clientInfo, logoutContext, token => capturedToken = token);

        var result = await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var issued = result.GetSuccess();
        Assert.Same(capturedToken, issued.Token);
        Assert.Equal(EncodedJwt, issued.EncodedJwt);

        _jwtFormatter.Verify(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()), Times.Once);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ShouldUseClientJwtFormatterForEncoding()
    {
        var clientInfo = CreateClientInfo();
        var logoutContext = CreateLogoutContext();

        JsonWebToken? formattedToken = null;
        ClientInfo? formattedClient = null;

        _subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, SubjectId, clientInfo))
            .Returns(SubjectId);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, client, _) =>
            {
                formattedToken = token;
                formattedClient = client;
            })
            .ReturnsAsync(EncodedJwt);

        await _service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(formattedToken);
        Assert.Same(clientInfo, formattedClient);

        _jwtFormatter.Verify(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()), Times.Once);
    }

    [Fact]
    public async Task CreateLogoutTokenAsync_ATokenNoTenantKeySigns_IsRefused()
    {
        var clientInfo = CreateClientInfo();
        clientInfo.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.ES256;
        _subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, SubjectId, clientInfo))
            .Returns(SubjectId);
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        var serviceKeys = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        serviceKeys
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new JsonWebKey[] { new RsaJsonWebKey { KeyId = "sig-rs256", Algorithm = SigningAlgorithms.RS256 } }
                .ToAsyncEnumerable());
        var service = new LogoutTokenService(
            new Mock<ILogger<LogoutTokenService>>().Object,
            new FakeTimeProvider(_currentTime),
            _subjectTypeConverter.Object,
            new ClientJwtFormatter(
                NullLogger<ClientJwtFormatter>.Instance,
                new ProfiledJwtIssuer(creator.Object, TestEncryptionAlgorithms.Every),
                new ClientEncryptionKeyResolver(
                    new ProfiledJwtIssuer(creator.Object, TestEncryptionAlgorithms.Every),
                    new Mock<IClientKeysProvider>(MockBehavior.Strict).Object,
                    TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
                serviceKeys.Object, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered),
            _tokenIdGenerator.Object);

        var result = await service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, CreateLogoutContext());

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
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
            .Setup(c => c.Convert(TestTenant.Matched, logoutContext.SubjectId, clientInfo))
            .Returns(logoutContext.SubjectId);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, _, _) => captureToken(token))
            .ReturnsAsync(EncodedJwt);
    }
}
