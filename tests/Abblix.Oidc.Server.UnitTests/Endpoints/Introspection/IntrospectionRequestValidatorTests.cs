// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Validation;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Introspection;

public class IntrospectionRequestValidatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    // Long enough that no budget replenishes mid-test: the refusal is under test, not the clock.
    private static readonly TimeSpan OneMinute = TimeSpan.FromMinutes(1);

    // More calls than the default budget permits, so a run that reaches the end proves no budget applied.
    private const int RequestsBeyondAnyDefaultBudget = 1001;

    private const string OtherClientId = "another_client";

    private readonly Mock<ILogger<IntrospectionRequestValidator>> _logger;
    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly Mock<IAuthServiceJwtReader> _jwtValidator;
    private readonly IntrospectionRequestValidator _validator;

    public IntrospectionRequestValidatorTests()
    {
        _logger = new Mock<ILogger<IntrospectionRequestValidator>>();
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _jwtValidator = new Mock<IAuthServiceJwtReader>(MockBehavior.Strict);

        // What is recorded about a token refuses none here: each test decides its outcome by what the token read gives
        _jwtValidator
            .Setup(v => v.ReadRecordsAsync(It.IsAny<TenantDefinition>(), It.IsAny<IClientInfoProvider>(), It.IsAny<JsonWebToken>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync((TenantDefinition _, IClientInfoProvider _, JsonWebToken token, ValidationOptions _) => token);
        _validator = CreateValidator(new CallerRateLimitOptions());
    }

    private IntrospectionRequestValidator CreateValidator(CallerRateLimitOptions rateLimit)
        => new(
            _logger.Object,
            _clientAuthenticator.Object,
            Clients,
            _jwtValidator.Object,
            CallerRateLimiters.Create(rateLimit));

    private static IntrospectionRequest CreateIntrospectionRequest(string token = "token_value")
    {
        return new IntrospectionRequest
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
            ClientSecret = "secret",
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
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(introspectionRequest, validRequest.Model);
        Assert.Equal(token, validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidClient_ShouldReturnInvalidClientError()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        Assert.Equal("The client is not authorized", error.ErrorDescription);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    // RFC 7662 section 2.1 requires some form of authorization to prevent token scanning: a client_id alone
    // is not a credential.
    [Fact]
    public async Task ValidateAsync_WithPublicClient_ShouldReturnInvalidClientError()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var publicClient = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(publicClient));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<UnauthenticatedCallerError>(error);
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        _jwtValidator.VerifyNoOtherCalls();
    }

    // RFC 9701 section 5: the server "MUST refuse to serve introspection requests that don't authenticate the
    // caller and return an HTTP status code 400"
    [Fact]
    public async Task ValidateAsync_WithNoCredential_IsAnUnauthenticatedCaller()
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.NoCredential);

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateIntrospectionRequest(),
            new ClientRequest { ClientId = TestConstants.DefaultClientId });

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<UnauthenticatedCallerError>(error);
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        _jwtValidator.VerifyNoOtherCalls();
    }

    // RFC 6749 section 5.2 names two Authorization header lines invalid_request, so they are not read as none.
    [Fact]
    public async Task ValidateAsync_WithTwoAuthorizationHeaders_IsInvalidRequestNotAnUnauthenticatedCaller()
    {
        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateIntrospectionRequest(),
            new ClientRequest
            {
                ClientId = TestConstants.DefaultClientId,
                AuthorizationHeaderLines = ["Basic Y2xpZW50OnNlY3JldA==", "Basic Y2xpZW50OnNlY3JldA=="],
            });

        Assert.True(result.TryGetFailure(out var error));
        Assert.Same(ErrorFactory.MoreThanOneAuthorizationHeader, error);
    }

    // RFC 6749 section 5.2 answers 401 to any attempt through the Authorization header, an unparsable one included.
    [Fact]
    public async Task ValidateAsync_WithAnUnparsableAuthorizationHeader_IsNotAnUnauthenticatedCaller()
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateIntrospectionRequest(),
            new ClientRequest { ClientId = TestConstants.DefaultClientId, AuthorizationHeaderLines = ["Basic ,"] });

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsNotType<UnauthenticatedCallerError>(error);
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
    }

    // RFC 7662 section 2.3 answers an invalid credential 401 as RFC 6749 section 5.2 does: a plain
    // invalid_client, not the unauthenticated caller of RFC 9701.
    [Fact]
    public async Task ValidateAsync_WithAFailedCredential_IsAPlainInvalidClient()
    {
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsNotType<UnauthenticatedCallerError>(error);
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnInvalidToken()
    {
        var introspectionRequest = CreateIntrospectionRequest();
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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(introspectionRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    // The refusal quotes what the sender wrote, a key identifier included, so the record sanitizes it.
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_RecordsTheRefusalOnOneLine()
    {
        var loggers = new RecordingLoggerFactory();
        var validator = new IntrospectionRequestValidator(
            new Logger<IntrospectionRequestValidator>(loggers),
            _clientAuthenticator.Object,
            Clients,
            _jwtValidator.Object,
            CallerRateLimiters.Create(new CallerRateLimitOptions()));
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));
        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "No signing key matched: kid='sent\r\nforged'"));

        await validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());

        var record = Assert.Single(loggers.Entries);
        Assert.IsType<Sanitized>(record.Value("JwtValidationError"));
        Assert.DoesNotContain('\n', record.Message);
        Assert.DoesNotContain('\r', record.Message);
    }

    // RFC 7662 section 2.2: a token of another type, such as an ID token, is inactive like any invalid one.
    [Fact]
    public async Task ValidateAsync_WithATokenOfAnotherType_ShouldReturnInvalidToken()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), TokenTypesArg.Is(JwtTypes.IntrospectableTokens), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an ID token"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Null(validRequest.Token);
    }

    [Fact]
    public async Task ValidateAsync_WithClientIdMismatch_ShouldReturnInvalidToken()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken("different_client");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(introspectionRequest, validRequest.Model);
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
    public async Task ValidateAsync_ReportsOnlyTheTokensOfTheClientAsking_DecidedBeforeTheRecords(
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

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(owned ? token : null, validRequest.Token);
        _jwtValidator.Verify(
            v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), token, It.IsAny<ValidationOptions>()),
            owned ? Times.Once() : Times.Never());
    }

    // RFC 7662 section 4: a protected resource may be told about a token that is not its own.
    [Fact]
    public async Task ValidateAsync_ReportsAnotherClientsToken_ToAClientAuthorizedToIntrospectIt()
    {
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId) { AllowCrossClientIntrospection = true };
        var token = CreateValidJsonWebToken("different_client");
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));
        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(token, validRequest.Token);
        _jwtValidator.Verify(v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), token, It.IsAny<ValidationOptions>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldAuthenticateClientBeforeValidatingToken()
    {
        var introspectionRequest = CreateIntrospectionRequest();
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

        await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("authenticate", callOrder[0]);
        Assert.Equal("validate", callOrder[1]);
    }

    [Fact]
    public async Task ValidateAsync_WhenClientAuthFails_ShouldNotValidateToken()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(ClientAuthenticationFailures.InvalidCredential));

        await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassTokenToJwtValidator()
    {
        var token = "specific_token_value_123";
        var introspectionRequest = CreateIntrospectionRequest(token);
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var jwt = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(jwt);

        await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPreserveRequestModel()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(introspectionRequest, validRequest.Model);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldIncludeValidatedToken()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(token, validRequest.Token);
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

        var first = await validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());
        var second = await validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(first.TryGetSuccess(out _));
        Assert.True(second.TryGetFailure(out var error));
        var refusal = Assert.IsType<TooManyRequestsError>(error);
        Assert.Equal(ErrorCodes.TemporarilyUnavailable, refusal.Error);
        Assert.Equal(CallerRateLimiters.Introspection, refusal.Budget);
        Assert.NotNull(refusal.RetryAfter);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    // The budget is per client: without that, one looping resource server takes introspection down for all.
    [Fact]
    public async Task ValidateAsync_WhenOneClientIsOverItsBudget_ShouldStillAnswerAnother()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = 1, Window = OneMinute });

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns<TenantDefinition, ClientRequest, IClientInfoProvider>((_, request, _) => Task.FromResult<Result<ClientInfo, OidcError>>(new ClientInfo(request.ClientId!)));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken(OtherClientId));

        await validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());
        var spent = await validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());
        var other = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            CreateIntrospectionRequest(),
            CreateClientRequest(OtherClientId));

        Assert.True(spent.TryGetFailure(out var error));
        Assert.IsType<TooManyRequestsError>(error);
        Assert.True(other.TryGetSuccess(out _));
    }

    // Hosts that configure no limit rely on every request being answered.
    [Fact]
    public async Task ValidateAsync_WithNoLimitConfigured_ShouldAnswerEveryRequest()
    {
        var validator = CreateValidator(new CallerRateLimitOptions { PermitLimit = null });
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(CreateValidJsonWebToken());

        for (var attempt = 0; attempt < RequestsBeyondAnyDefaultBudget; attempt++)
        {
            var result = await validator.ValidateAsync(SingleIssuer.Tenant, CreateIntrospectionRequest(), CreateClientRequest());
            Assert.True(result.TryGetSuccess(out _));
        }
    }

    [Fact]
    public async Task ValidateAsync_ShouldCheckTokenClientIdMatchesAuthenticatedClient()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .Returns(Task.FromResult<Result<ClientInfo, OidcError>>(clientInfo));

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest.Token);
        Assert.Equal(clientInfo.ClientId, validRequest.Token.Payload.ClientId);
    }
}
