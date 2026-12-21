// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using System.Threading.RateLimiting;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Utils;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Revocation;

public class RevocationRequestValidatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    // Long enough that no budget replenishes mid-test: the refusal is under test, not the clock.
    private static readonly TimeSpan OneMinute = TimeSpan.FromMinutes(1);

    // Far past a budget of one, so a run that answers them all shows the caller was never counted.
    private const int RequestsWellPastTheBudget = 10;

    // Every request appears to come from this address, so the per-source budget has one to count against.
    private static readonly IPAddress Source = IPAddress.Parse("203.0.113.7");

    private static readonly IPAddress AnotherSource = IPAddress.Parse("203.0.113.8");

    // Authenticates with its identifier alone, which revocation admits and introspection refuses.
    private static ClientInfo PublicClient => new(TestConstants.DefaultClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
    };

    private static ClientInfo AnotherPublicClient => PublicClientNamed(TestConstants.AlternativeClientId);

    // Short enough that a crafted registration's name can be built by appending the address to it.
    private const string NamedClientId = "spa-client";

    private static ClientInfo PublicClientNamed(string clientId) => new(clientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
    };

    private readonly Mock<ILogger<RevocationRequestValidator>> _logger;
    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly Mock<IAuthServiceJwtReader> _jwtValidator;
    private readonly Mock<IRequestInfoProvider> _requestInfoProvider;
    private readonly RevocationRequestValidator _validator;

    public RevocationRequestValidatorTests()
    {
        _logger = new Mock<ILogger<RevocationRequestValidator>>();
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _jwtValidator = new Mock<IAuthServiceJwtReader>(MockBehavior.Strict);

        // What is recorded about a token refuses none here: each test decides its outcome by what the token read gives
        _jwtValidator
            .Setup(v => v.ReadRecordsAsync(It.IsAny<TenantDefinition>(), It.IsAny<IClientInfoProvider>(), It.IsAny<JsonWebToken>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync((TenantDefinition _, IClientInfoProvider _, JsonWebToken token, ValidationOptions _) => token);
        _requestInfoProvider = new Mock<IRequestInfoProvider>();
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(Source);
        _validator = CreateValidator(new CallerRateLimitOptions());
    }

    private RevocationRequestValidator CreateValidator(CallerRateLimitOptions rateLimit)
        => CreateValidator(CallerRateLimiters.Create(rateLimit));

    private RevocationRequestValidator CreateValidator(
        PartitionedRateLimiter<(string ClientId, string? Source)> rateLimiter,
        RecordingLoggerFactory? recorded = null)
        => new(
            _logger.Object,
            _clientAuthenticator.Object,
            Clients,
            _jwtValidator.Object,
            rateLimiter,
            _requestInfoProvider.Object,
            new UnnamedSourceNotice(
                new Logger<UnnamedSourceNotice>(recorded ?? new RecordingLoggerFactory()),
                Options.Create(new OidcOptions())));

    private static RevocationRequest CreateRevocationRequest(string token = "token_value")
    {
        return new RevocationRequest
        {
            Token = token,
            TokenTypeHint = TokenTypeHints.AccessToken,
        };
    }

    private static ClientRequest CreateClientRequest(string clientId = TestConstants.DefaultClientId)
    {
        return new ClientRequest
        {
            ClientId = clientId,
        };
    }

    private static JsonWebToken CreateValidJsonWebToken(string clientId = TestConstants.DefaultClientId)
    {
        var token = new JsonWebToken { Header = { Type = JsonWebTokenTypes.AccessToken } };
        token.Payload.ClientId = clientId;
        token.Payload.JwtId = "jwt_id_123";
        return token;
    }

    [Fact]
    public async Task ValidateAsync_WithValidClientAndToken_ShouldReturnValidRequest()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(revocationRequest, validRequest.Model);
        Assert.Equal(token, validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidClient_ShouldReturnInvalidClientError()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        Assert.Equal("The client is not authorized", error.ErrorDescription);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    // RFC 7009 section 5 admits a public client by "a valid client_id": rejecting it would leave SPA and
    // native clients unable to revoke their refresh tokens on logout.
    [Fact]
    public async Task ValidateAsync_WithPublicClient_ShouldValidateToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var publicClient = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(publicClient));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(token, validRequest.Token);
    }

    // RFC 7009 section 2.2: an invalid token is answered with success, its purpose already achieved.
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnInvalidToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var validationError = new JwtValidationError(
            JwtError.InvalidToken,
            "Token is expired");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(revocationRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    // RFC 7009 section 2.2: a token of another type, such as an ID token, is treated like any invalid one.
    [Fact]
    public async Task ValidateAsync_WithATokenOfAnotherType_ShouldReturnInvalidToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), TokenTypesArg.Is(JwtTypes.IntrospectableTokens), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an ID token"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Null(validRequest.Token);
    }

    [Fact]
    public async Task ValidateAsync_WithClientIdMismatch_ShouldReturnInvalidToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken("different_client");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(revocationRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    // Ownership is decided before the records are read: reading those of a superseded refresh token revokes
    // its grant.
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken, TestConstants.DefaultClientId, null, true)]
    [InlineData(JwtTypes.RefreshToken, TestConstants.DefaultClientId, null, true)]
    [InlineData(JwtTypes.RegistrationAccessToken, null, TestConstants.DefaultClientId, true)]
    [InlineData(JsonWebTokenTypes.AccessToken, "different_client", TestConstants.DefaultClientId, false)]
    [InlineData(JsonWebTokenTypes.AccessToken, null, TestConstants.DefaultClientId, false)]
    [InlineData(JwtTypes.RefreshToken, "different_client", null, false)]
    [InlineData(JwtTypes.RegistrationAccessToken, null, "different_client", false)]
    [InlineData(JwtTypes.RegistrationAccessToken, TestConstants.DefaultClientId, "different_client", false)]
    [InlineData(JwtTypes.InitialAccessToken, null, "registration-portal", false)]
    [InlineData(JwtTypes.InitialAccessToken, TestConstants.DefaultClientId, TestConstants.DefaultClientId, false)]
    public async Task ValidateAsync_ActsOnlyOnTheTokensOfTheClientAsking_DecidedBeforeTheRecords(
        string type, string? clientIdClaim, string? subject, bool owned)
    {
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = new JsonWebToken { Header = { Type = type } };
        token.Payload.ClientId = clientIdClaim;
        token.Payload.Subject = subject;
        token.Payload.JwtId = "jwt_id_123";

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));
        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(owned ? token : null, validRequest.Token);
        _jwtValidator.Verify(
            v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), token, It.IsAny<ValidationOptions>()),
            owned ? Times.Once() : Times.Never());
    }

    [Fact]
    public async Task ValidateAsync_ShouldAuthenticateClientBeforeValidatingToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        var callOrder = new System.Collections.Generic.List<string>();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Callback(new Action<TenantDefinition, ClientRequest, IClientInfoProvider>((_, _, _) => callOrder.Add("authenticate")))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Callback(new Action<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, ValidationOptions>((_, _, _, _, _, __) => callOrder.Add("validate")))
            .ReturnsAsync(token);

        await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("authenticate", callOrder[0]);
        Assert.Equal("validate", callOrder[1]);
    }

    [Fact]
    public async Task ValidateAsync_WhenClientAuthFails_ShouldNotValidateToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassTokenToJwtValidator()
    {
        var token = "specific_token_value_123";
        var revocationRequest = CreateRevocationRequest(token);
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var jwt = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(jwt);

        await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPreserveRequestModel()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(revocationRequest, validRequest.Model);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldIncludeValidatedToken()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(token, validRequest.Token);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCheckTokenClientIdMatchesAuthenticatedClient()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest.Token);
        Assert.Equal(clientInfo.ClientId, validRequest.Token.Payload.ClientId);
    }

    // Reading the token costs a signature verification per call, so a caller over its budget must not reach it.
    [Fact]
    public async Task ValidateAsync_WhenTheClientIsOverItsBudget_ShouldRefuseBeforeReadingTheToken()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        var first = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        var second = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(first.TryGetSuccess(out _));
        Assert.True(second.TryGetFailure(out var error));
        var refusal = Assert.IsType<TooManyRequestsError>(error);
        Assert.Equal(ErrorCodes.TemporarilyUnavailable, refusal.Error);
        Assert.Equal(CallerRateLimiters.Revocation, refusal.Budget);
        Assert.NotNull(refusal.RetryAfter);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    // A public client spends a budget named by its identifier and source address: the address is the half
    // the sender cannot choose.
    [Fact]
    public async Task ValidateAsync_WhenAPublicClientAsksRepeatedlyFromOneSource_ShouldRefuseThatSource()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(PublicClient));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        var first = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        var second = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(first.TryGetSuccess(out _));
        Assert.True(second.TryGetFailure(out var error));
        Assert.IsType<TooManyRequestsError>(error);

        // The token in the second request was never read, which is the work this is protecting.
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WhenOneSourceFloodsAPublicClient_ShouldStillAnswerAnotherSource()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(PublicClient));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        var flooded = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(AnotherSource);
        var elsewhere = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(flooded.TryGetFailure(out var error));
        Assert.IsType<TooManyRequestsError>(error);
        Assert.True(elsewhere.TryGetSuccess(out _), "a user of that client elsewhere lost their logout");
    }

    // Public clients behind one gateway share an address, so a budget named by it alone would let a flood
    // under one identifier take away another's logout.
    [Fact]
    public async Task ValidateAsync_WhenOneSourceFloodsAPublicClient_ShouldStillAnswerAnotherClientThere()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(PublicClient));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        var flooded = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(AnotherPublicClient));

        var neighbor = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateRevocationRequest(),
            CreateClientRequest(TestConstants.AlternativeClientId));

        Assert.True(flooded.TryGetFailure(out var error));
        Assert.IsType<TooManyRequestsError>(error);
        Assert.True(
            neighbor.TryGetSuccess(out _),
            "another public client at the same address lost its logout");
    }

    // Charged to no budget, so the server says so once rather than silently refusing nobody.
    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public async Task ValidateAsync_WhenAPublicClientsAddressCannotBeNamed_ShouldReportItOnce(bool isPublic, int reported)
    {
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns((IPAddress?)null);
        var recorded = new RecordingLoggerFactory();
        var validator = CreateValidator(CallerRateLimiters.Create(new CallerRateLimitOptions()), recorded);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(
                isPublic ? PublicClientNamed(TestConstants.DefaultClientId) : new ClientInfo(TestConstants.DefaultClientId)));
        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.Equal(reported, recorded.Entries.Count(
            entry => entry.EventId.Id == LogEvents.RateLimiting.UnnamedSourceNotice.BudgetLeavesUncharged));
    }

    // A client over its own budget and one over its per-address budget need different operator answers, so
    // the record names which, with the address in the second.
    [Fact]
    public async Task ValidateAsync_WhenACallerIsRefused_ShouldRecordTheBudgetItSpent()
    {
        var recorded = new RecordingLoggerFactory();
        var validator = new RevocationRequestValidator(
            new Logger<RevocationRequestValidator>(recorded),
            _clientAuthenticator.Object,
            Clients,
            _jwtValidator.Object,
            CallerRateLimiters.Create(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute }),
            _requestInfoProvider.Object,
            new UnnamedSourceNotice(
                new Logger<UnnamedSourceNotice>(new RecordingLoggerFactory()),
                Options.Create(new OidcOptions())));

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(TestConstants.DefaultClientId)));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(AnotherPublicClient));

        await validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateRevocationRequest(),
            CreateClientRequest(TestConstants.AlternativeClientId));

        await validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateRevocationRequest(),
            CreateClientRequest(TestConstants.AlternativeClientId));

        var refusals = recorded.Entries
            .Where(entry => entry.EventId.Id is
                LogEvents.Endpoints.RevocationRequestValidator.CallerRateLimited or
                LogEvents.Endpoints.RevocationRequestValidator.CallerAndSourceRateLimited)
            .ToArray();

        var forTheClient = Assert.Single(
            refusals,
            entry => entry.EventId.Id == LogEvents.Endpoints.RevocationRequestValidator.CallerRateLimited);

        Assert.Contains(TestConstants.DefaultClientId, forTheClient.Message);

        var forThePair = Assert.Single(
            refusals,
            entry => entry.EventId.Id ==
                     LogEvents.Endpoints.RevocationRequestValidator.CallerAndSourceRateLimited);

        Assert.Contains(TestConstants.AlternativeClientId, forThePair.Message);
        Assert.Contains(Source.ToString(), forThePair.Message);
    }

    // Client identifiers are unconstrained, so joining the key's halves into one string would let a
    // registration named like another budget spend it.
    [Fact]
    public async Task ValidateAsync_WhenAClientIsNamedLikeAnothersBudget_ShouldNotSpendIt()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo($"{NamedClientId}@{Source}")));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        var spender = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(PublicClientNamed(NamedClientId)));

        var impersonated = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateRevocationRequest(),
            CreateClientRequest(NamedClientId));

        Assert.True(spender.TryGetSuccess(out _));
        Assert.True(
            impersonated.TryGetSuccess(out _),
            "a client named after another caller's budget spent it");
    }

    // A dual-stack server reports one peer as IPv4 or as IPv4-mapped IPv6: two keys would double its budget.
    [Fact]
    public async Task ValidateAsync_WhenOneSourceArrivesUnderBothAddressForms_ShouldSpendOneBudget()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(IPAddress.Parse($"::ffff:{Source}"));

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(PublicClient));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        var overIpv6 = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(Source);
        var overIpv4 = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(overIpv6.TryGetSuccess(out _));
        Assert.True(
            overIpv4.TryGetFailure(out var error),
            "the same sender held two budgets, one per spelling of its address");
        Assert.IsType<TooManyRequestsError>(error);
    }

    // A confidential client is authenticated, so its instances share one budget wherever they ask from.
    [Fact]
    public async Task ValidateAsync_WhenAConfidentialClientAsksFromTwoSources_ShouldSpendOneBudget()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(TestConstants.DefaultClientId)));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        var first = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns(AnotherSource);
        var fromAnotherInstance = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateRevocationRequest(),
            CreateClientRequest());

        Assert.True(first.TryGetSuccess(out _));
        Assert.True(
            fromAnotherInstance.TryGetFailure(out var error),
            "one registration held a budget per address it asked from");
        Assert.IsType<TooManyRequestsError>(error);
    }

    // With no source address only the identifier is left, which a stranger could spend: nothing is charged.
    [Fact]
    public async Task ValidateAsync_WhenAPublicClientsSourceCannotBeNamed_ShouldChargeNothing()
    {
        _requestInfoProvider.Setup(p => p.RemoteIpAddress).Returns((IPAddress?)null);
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(PublicClient));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        for (var attempt = 0; attempt < RequestsWellPastTheBudget; attempt++)
        {
            var result = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
            Assert.True(result.TryGetSuccess(out _), $"a public client was refused on attempt {attempt + 1}");
        }
    }

    // The budget is on by default: the limit is read from the defaults and only the window is stated here.
    [Fact]
    public async Task ValidateAsync_WithTheDefaultBudget_ShouldRefuseAClientThatLoopsPastIt()
    {
        var defaults = new CallerRateLimitOptions { Window = OneMinute };
        Assert.True(defaults.PermitLimit.HasValue, "the budget must be on without a host configuring one");
        var validator = CreateValidator(defaults);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(TestConstants.DefaultClientId)));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        var last = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());
        for (var attempt = 1; attempt <= defaults.PermitLimit.Value; attempt++)
            last = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(last.TryGetFailure(out var error), "a client past the default budget was still answered");
        Assert.IsType<TooManyRequestsError>(error);
    }

    // A concurrency limiter bounds the token validation only if the permit is held while it runs.
    [Fact]
    public async Task ValidateAsync_WhileTheTokenIsBeingRead_ShouldStillHoldTheBudget()
    {
        var validator = CreateValidator(
            PartitionedRateLimiter.Create<(string ClientId, string? Source), (string, string?)>(
                caller => RateLimitPartition.GetConcurrencyLimiter(
                    caller,
                    _ => new ConcurrencyLimiterOptions { PermitLimit = 1, QueueLimit = 0 })));

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(TestConstants.DefaultClientId)));

        // Requesting from inside the first token validation tells a held budget from a released one. Re-entered
        // once: a budget released too early would otherwise overflow the stack and take the whole suite down.
        var reentered = false;
        OidcError? reentrantError = null;
        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Returns(async () =>
            {
                if (!reentered)
                {
                    reentered = true;
                    var reentrant = await validator.ValidateAsync(
                        SingleIssuer.Tenant,
                        CreateRevocationRequest(),
                        CreateClientRequest());

                    reentrantError = reentrant.TryGetFailure(out var failure) ? failure : null;
                }

                return CreateValidJsonWebToken();
            });

        var first = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(first.TryGetSuccess(out _));
        Assert.IsType<TooManyRequestsError>(reentrantError);
    }

    // Signing out revokes the session's tokens and then revokes the refresh token here, so no warning is due.
    // RFC 7009 section 2.2 answers it as an invalid token.
    [Fact]
    public async Task ValidateAsync_WithATokenAlreadyRevoked_ShouldNotWarn()
    {
        var recorded = await ValidateRecordingAsync(
            new JwtValidationError(JwtError.TokenRevoked, "Tokens issued before the revocation cutoff are rejected"));

        Assert.DoesNotContain(recorded, entry => entry.Level >= LogLevel.Warning);
        var entry = Assert.Single(
            recorded,
            entry => entry.EventId.Id == LogEvents.Endpoints.RevocationRequestValidator.TokenAlreadyRevoked);
        Assert.Equal(LogLevel.Information, entry.Level);
    }

    [Theory]
    [InlineData(JwtError.InvalidToken)]
    [InlineData(JwtError.TokenAlreadyUsed)]
    [InlineData(JwtError.MalformedToken)]
    [InlineData(JwtError.InvalidAlgorithm)]
    [InlineData(JwtError.InvalidTokenType)]
    [InlineData(JwtError.InvalidHeader)]
    [InlineData(JwtError.InvalidSignature)]
    public async Task ValidateAsync_WithAnyOtherRefusal_ShouldWarn(JwtError error)
    {
        var recorded = await ValidateRecordingAsync(new JwtValidationError(error, "The token was not accepted"));

        var entry = Assert.Single(
            recorded,
            entry => entry.EventId.Id == LogEvents.Endpoints.RevocationRequestValidator.TokenValidationFailed);
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    // A reason added later must be answered as RFC 7009 section 2.2 asks, not thrown.
    [Fact]
    public async Task ValidateAsync_LogsEveryRefusalAtSomeLevel()
    {
        foreach (var error in Enum.GetValues<JwtError>())
        {
            var recorded = await ValidateRecordingAsync(new JwtValidationError(error, "The token was not accepted"));
            Assert.NotEmpty(recorded);
        }
    }

    private async Task<List<LogRecord>> ValidateRecordingAsync(JwtValidationError refusal)
    {
        var recorded = new RecordingLoggerFactory();
        var validator = new RevocationRequestValidator(
            new Logger<RevocationRequestValidator>(recorded),
            _clientAuthenticator.Object,
            Clients,
            _jwtValidator.Object,
            CallerRateLimiters.Create(new CallerRateLimitOptions()),
            _requestInfoProvider.Object,
            new UnnamedSourceNotice(
                new Logger<UnnamedSourceNotice>(new RecordingLoggerFactory()),
                Options.Create(new OidcOptions())));

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(TestConstants.DefaultClientId)));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(refusal);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, CreateRevocationRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Null(validRequest.Token);
        return recorded.Entries;
    }
}
