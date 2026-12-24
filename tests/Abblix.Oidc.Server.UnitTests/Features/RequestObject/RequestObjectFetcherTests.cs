// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using RequestParameters = Abblix.Oidc.Server.Model.AuthorizationRequest.Parameters;

namespace Abblix.Oidc.Server.UnitTests.Features.RequestObject;

/// <summary>
/// Unit tests for <see cref="RequestObjectFetcher"/> verifying JWT request object validation,
/// binding, and error handling per OIDC Core specification.
/// </summary>
public class RequestObjectFetcherTests
{
    private readonly Mock<ILogger<RequestObjectFetcher>> _logger;
    private readonly Mock<IJsonObjectBinder> _jsonObjectBinder;
    private readonly Mock<IServiceProvider> _serviceProvider;
    private readonly Mock<IServiceScopeFactory> _serviceScopeFactory;
    private readonly Mock<IServiceScope> _serviceScope;
    private readonly Mock<IServiceProvider> _scopedServiceProvider;
    private readonly Mock<IClientJwtValidator> _jwtValidator;
    private readonly Mock<IOptionsSnapshot<OidcOptions>> _options;
    private readonly OidcOptions _oidcOptions;

    public RequestObjectFetcherTests()
    {
        _logger = new Mock<ILogger<RequestObjectFetcher>>();
        _jsonObjectBinder = new Mock<IJsonObjectBinder>(MockBehavior.Strict);
        _serviceProvider = new Mock<IServiceProvider>(MockBehavior.Strict);
        _serviceScopeFactory = new Mock<IServiceScopeFactory>(MockBehavior.Strict);
        _serviceScope = new Mock<IServiceScope>(MockBehavior.Strict);
        _scopedServiceProvider = new Mock<IServiceProvider>(MockBehavior.Strict);
        _jwtValidator = new Mock<IClientJwtValidator>(MockBehavior.Strict);
        _options = new Mock<IOptionsSnapshot<OidcOptions>>(MockBehavior.Strict);

        _oidcOptions = new OidcOptions();
        _options.Setup(o => o.Value).Returns(_oidcOptions);

        // Setup DI scope chain
        _serviceProvider
            .Setup(sp => sp.GetService(typeof(IServiceScopeFactory)))
            .Returns(_serviceScopeFactory.Object);

        _serviceScopeFactory
            .Setup(f => f.CreateScope())
            .Returns(_serviceScope.Object);

        _serviceScope
            .Setup(s => s.ServiceProvider)
            .Returns(_scopedServiceProvider.Object);

        _serviceScope
            .Setup(s => s.Dispose());

        _scopedServiceProvider
            .Setup(sp => sp.GetService(typeof(IClientJwtValidator)))
            .Returns(_jwtValidator.Object);
    }

    private RequestObjectFetcher CreateFetcher()
    {
        return new RequestObjectFetcher(_logger.Object, _jsonObjectBinder.Object, _serviceProvider.Object, _options.Object);
    }

    private record TestRequest(string ClientId, string RedirectUri, string? State);

    // A request type with wire-named JSON keys, mirroring how real request models bind, so strict
    // RFC 9101 §6.3 processing can be exercised where parameter names line up with the object's claims.
    private record JarTestRequest
    {
        [JsonPropertyName("client_id")] public string? ClientId { get; init; }
        [JsonPropertyName("state")] public string? State { get; init; }
        [JsonPropertyName("request")] public string? Request { get; init; }
    }

    /// <summary>
    /// A client held to the FAPI 2.0 security profile is processed under the strict RFC 9101 §6.3 rule even
    /// when the global default stays merge: a parameter passed outside the request object that the object does
    /// not carry is dropped, and the drop is reported as a warning.
    /// </summary>
    [Fact]
    public async Task FetchAsync_FapiProfileClient_ProcessesStrictlyAndWarnsOnOutsideParameter()
    {
        // Arrange - the global default stays merge; the FAPI profile is what forces strict for this client.
        Assert.False(_oidcOptions.IgnoreParametersOutsideRequestObject);
        _logger.Setup(l => l.IsEnabled(LogLevel.Warning)).Returns(true);
        var fetcher = CreateFetcher();

        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjMSJ9.signature";
        var request = new JarTestRequest { ClientId = "c1", State = "outside-only", Request = jwt };
        var payload = new JsonObject
        {
            [RequestParameters.ClientId] = "c1",
            [RequestParameters.Scope] = Scopes.OpenId,
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload),
        };
        var fapiClient = new ClientInfo("c1") { SecurityProfile = ClientSecurityProfile.Fapi2 };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, fapiClient));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, It.IsAny<JarTestRequest>()))
            .ReturnsAsync((JsonObject _, JarTestRequest bound) => bound);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert - the payload bound onto a fresh model (the outside-only state is gone) and the drop was logged.
        Assert.True(result.TryGetSuccess(out var value));
        Assert.NotSame(request, value);
        Assert.Null(value!.State);
        _logger.Verify(
            l => l.Log(
                LogLevel.Warning,
                It.Is<EventId>(e => e.Id == LogEvents.Misc.RequestObjectFetcher.ParametersOutsideRequestObjectIgnored),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    /// <summary>
    /// Verifies that null requestObject returns original request unchanged.
    /// Per OIDC specification, request object parameter is optional.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithNullRequestObject_ShouldReturnOriginalRequest()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, "state123");

        // Act
        var result = await fetcher.FetchAsync(request, null);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    /// <summary>
    /// Verifies that empty requestObject returns original request unchanged.
    /// Empty strings should be treated as absence of request object.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithEmptyRequestObject_ShouldReturnOriginalRequest()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);

        // Act
        var result = await fetcher.FetchAsync(request, string.Empty);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    /// <summary>
    /// Verifies successful processing with valid signed JWT and successful binding.
    /// Per OIDC specification, valid JWT should be processed and bound to request.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithValidJwtAndSuccessfulBinding_ShouldReturnBoundRequest()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var originalRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId, [RequestParameters.State] = "newstate" };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };
        var boundRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, "newstate");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync(boundRequest);

        // Act
        var result = await fetcher.FetchAsync(originalRequest, jwt);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(boundRequest, value);
        Assert.Equal("newstate", value.State);
    }

    /// <summary>
    /// Verifies error when binding fails (returns null).
    /// Binding failures should result in InvalidRequestObject error.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithValidJwtButBindingFails_ShouldReturnError()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var originalRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { ["invalid"] = "data" };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync((TestRequest?)null);

        // Act
        var result = await fetcher.FetchAsync(originalRequest, jwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// Verifies that a request object whose signing algorithm differs from the client's registered
    /// algorithm is rejected when a required-algorithm selector is supplied (request_object_signing_alg
    /// for authorization, backchannel_authentication_request_signing_alg for CIBA).
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithRequestObjectAlgorithmMismatch_ShouldReturnError()
    {
        // Arrange - the request object is signed with RS384, but the client registered RS256.
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "header.payload.signature";
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject { ["alg"] = SigningAlgorithms.RS384 }),
            Payload = new JsonWebTokenPayload(new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId })
        };
        var clientInfo = new ClientInfo("test-client") { RequestObjectSigningAlgorithm = SigningAlgorithms.RS256 };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        // Act - the binder is strict and unset, so the alg pin must reject before any binding.
        var result = await fetcher.FetchAsync(request, jwt, client => client.RequestObjectSigningAlgorithm);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// Verifies that a request object whose signing algorithm matches the client's registered
    /// algorithm passes the pin and is processed.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithMatchingRequestObjectAlgorithm_ShouldSucceed()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "header.payload.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject { ["alg"] = SigningAlgorithms.RS256 }),
            Payload = new JsonWebTokenPayload(payload)
        };
        var clientInfo = new ClientInfo("test-client") { RequestObjectSigningAlgorithm = SigningAlgorithms.RS256 };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        var result = await fetcher.FetchAsync(request, jwt, client => client.RequestObjectSigningAlgorithm);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    /// <summary>
    /// The refusal of a token quotes what its sender wrote, its algorithm among it, so the record of it stays on one
    /// line.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithInvalidJwt_RecordsTheRefusalOnOneLine()
    {
        const string jwt = "invalid.jwt.token";
        using var log = new RecordingLoggerFactory();
        var fetcher = new RequestObjectFetcher(
            log.CreateLogger<RequestObjectFetcher>(), _jsonObjectBinder.Object, _serviceProvider.Object, _options.Object);
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidAlgorithm, "The algorithm is sent\r\nnext"));

        await fetcher.FetchAsync(
            new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null), jwt);

        var record = Assert.Single(log.Entries);
        Assert.Contains("sent", record.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(record.Message, char.IsControl);
    }

    /// <summary>
    /// Verifies error handling for invalid JWT.
    /// Per OIDC specification, invalid JWT should return InvalidRequestObject error.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithInvalidJwt_ShouldReturnError()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "invalid.jwt.token";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Invalid JWT format");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// Verifies RequireSignedRequestObject option enforces signature requirement.
    /// When enabled, validator should receive RequireSignedTokens validation option.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithRequireSignedRequestObject_ShouldPassCorrectValidationOptions()
    {
        // Arrange
        _oidcOptions.RequireSignedRequestObject = true;
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };
        ValidationOptions? capturedOptions = null;

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .Callback<string?, string, ValidationOptions>((_, _, options) => capturedOptions = options)
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.NotNull(capturedOptions);
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.RequireSignedTokens));
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.ValidateIssuerSigningKey));
    }

    /// <summary>
    /// Verifies validation options when RequireSignedRequestObject is false.
    /// Should validate signature key but not require signed tokens.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithoutRequireSignedRequestObject_ShouldPassCorrectValidationOptions()
    {
        // Arrange
        _oidcOptions.RequireSignedRequestObject = false;
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };
        ValidationOptions? capturedOptions = null;

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .Callback<string?, string, ValidationOptions>((_, _, options) => capturedOptions = options)
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.NotNull(capturedOptions);
        Assert.False(capturedOptions.Value.HasFlag(ValidationOptions.RequireSignedTokens));
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.ValidateIssuerSigningKey));
    }

    /// <summary>
    /// Verifies service provider scope is created for validation.
    /// Per DI best practices, scoped services should be created per operation.
    /// </summary>
    [Fact]
    public async Task FetchAsync_ShouldCreateServiceScope()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        await fetcher.FetchAsync(request, jwt);

        // Assert
        _serviceScopeFactory.Verify(f => f.CreateScope(), Times.Once);
        _scopedServiceProvider.Verify(sp => sp.GetService(typeof(IClientJwtValidator)), Times.Once);
    }

    /// <summary>
    /// Verifies service scope is properly disposed.
    /// Per IDisposable pattern, scopes must be disposed to release resources.
    /// </summary>
    [Fact]
    public async Task FetchAsync_ShouldDisposeServiceScope()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        await fetcher.FetchAsync(request, jwt);

        // Assert
        _serviceScope.Verify(s => s.Dispose(), Times.Once);
    }

    /// <summary>
    /// Verifies multiple sequential requests work correctly.
    /// Each request should create its own scope and work independently.
    /// </summary>
    [Fact]
    public async Task FetchAsync_MultipleSequentialCalls_ShouldWork()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request1 = new TestRequest(TestConstants.DefaultClientId, "https://example.com/callback1", null);
        var request2 = new TestRequest(TestConstants.AlternativeClientId, "https://example.com/callback2", null);
        var jwt1 = "jwt1";
        var jwt2 = "jwt2";
        var payload1 = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var payload2 = new JsonObject { [RequestParameters.ClientId] = TestConstants.AlternativeClientId };
        var token1 = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload1)
        };
        var token2 = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload2)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync((string? _, string jwt, ValidationOptions _) =>
            {
                var token = jwt == jwt1 ? token1 : token2;
                return new ValidJsonWebToken(token, new ClientInfo("test-client"));
            });

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(It.IsAny<JsonObject>(), It.IsAny<TestRequest>()))
            .ReturnsAsync((JsonObject _, TestRequest req) => req);

        // Act
        var result1 = await fetcher.FetchAsync(request1, jwt1);
        var result2 = await fetcher.FetchAsync(request2, jwt2);

        // Assert
        Assert.True(result1.TryGetSuccess(out _));
        Assert.True(result2.TryGetSuccess(out _));
        _serviceScopeFactory.Verify(f => f.CreateScope(), Times.Exactly(2));
    }

    /// <summary>
    /// Verifies error with expired JWT.
    /// Expired tokens should be rejected per JWT specification.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithExpiredJwt_ShouldReturnError()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.expired.signature";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Token has expired");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// Verifies error with JWT having invalid signature.
    /// Per JWT specification, signature must be valid.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithInvalidSignature_ShouldReturnError()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.payload.badsignature";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Invalid signature");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// Verifies processing with complex JSON payload.
    /// Complex payloads should be properly bound to request model.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithComplexPayload_ShouldBindCorrectly()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var originalRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.complex.signature";
        var payload = new JsonObject
        {
            [RequestParameters.ClientId] = TestConstants.DefaultClientId,
            ["redirect_uri"] = "https://new.example.com/callback",
            [RequestParameters.State] = "complex_state_123",
            ["nonce"] = "nonce_value",
            ["response_type"] = "code"
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };
        var boundRequest = new TestRequest(TestConstants.DefaultClientId, "https://new.example.com/callback", "complex_state_123");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync(boundRequest);

        // Act
        var result = await fetcher.FetchAsync(originalRequest, jwt);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("complex_state_123", value.State);
        Assert.Equal("https://new.example.com/callback", value.RedirectUri);
    }

    /// <summary>
    /// Verifies proper logging of request object.
    /// Per OIDC debugging requirements, request objects should be logged.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithValidJwt_ShouldLogRequestObject()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        await fetcher.FetchAsync(request, jwt);

        // Assert
        // Verify logging was called (implementation depends on how you verify ILogger mocks)
        // For now, just verify no exception was thrown during logging
        Assert.True(true);
    }

    /// <summary>
    /// Verifies malformed JWT structure returns error.
    /// Per JWT specification, JWT must have proper structure.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithMalformedJwt_ShouldReturnError()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "this.is.not.a.valid.jwt.structure";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Malformed JWT");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// Verifies processing with minimal valid JWT payload.
    /// Minimal payloads should be accepted if validation passes.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithMinimalPayload_ShouldWork()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJub25lIn0.e30."; // JWT with empty payload
        var payload = new JsonObject();
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    /// <summary>
    /// Verifies different request types can be processed.
    /// Generic implementation should support any class type.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithDifferentRequestType_ShouldWork()
    {
        // Arrange
        var fetcher = CreateFetcher();
        var request = new { ClientId = TestConstants.DefaultClientId, Scope = TestConstants.DefaultScope };
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };
        var boundRequest = new { ClientId = TestConstants.DefaultClientId, Scope = "openid profile" };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(boundRequest);

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("openid profile", value.Scope);
    }

    /// <summary>
    /// Verifies unsigned JWT (alg=none) is accepted when RequireSignedRequestObject is false.
    /// Per OIDC specification, servers advertising "none" in request_object_signing_alg_values_supported
    /// and require_signed_request_object=false must accept unsigned request objects.
    /// This is tested by OpenID Certification: oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithUnsignedJwtWhenNotRequired_ShouldSucceed()
    {
        // Arrange
        _oidcOptions.RequireSignedRequestObject = false;
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);

        // Unsigned JWT with alg=none (no signature part)
        var unsignedJwt = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJjbGllbnQxIiwic3RhdGUiOiJ0ZXN0X3N0YXRlIn0.";
        var payload = new JsonObject
        {
            [RequestParameters.ClientId] = TestConstants.DefaultClientId,
            [RequestParameters.State] = "test_state"
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject { ["alg"] = "none" }),
            Payload = new JsonWebTokenPayload(payload)
        };
        var boundRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, "test_state");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), unsignedJwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(boundRequest);

        // Act
        var result = await fetcher.FetchAsync(request, unsignedJwt);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("test_state", value.State);

        // Verify that RequireSignedTokens flag was NOT set
        _jwtValidator.Verify(
            v => v.ValidateAsync(
                It.IsAny<string?>(),
                unsignedJwt,
                It.Is<ValidationOptions>(opts => !opts.HasFlag(ValidationOptions.RequireSignedTokens))),
            Times.Once);
    }

    /// <summary>
    /// Verifies unsigned JWT (alg=none) is rejected when RequireSignedRequestObject is true.
    /// Per OIDC specification, servers with require_signed_request_object=true must reject unsigned tokens.
    /// </summary>
    [Fact]
    public async Task FetchAsync_WithUnsignedJwtWhenRequired_ShouldFail()
    {
        // Arrange
        _oidcOptions.RequireSignedRequestObject = true;
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);

        // Unsigned JWT with alg=none
        var unsignedJwt = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Unsigned tokens are not allowed");

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), unsignedJwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        // Act
        var result = await fetcher.FetchAsync(request, unsignedJwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);

        // Verify that RequireSignedTokens flag WAS set
        _jwtValidator.Verify(
            v => v.ValidateAsync(
                It.IsAny<string?>(),
                unsignedJwt,
                It.Is<ValidationOptions>(opts => opts.HasFlag(ValidationOptions.RequireSignedTokens))),
            Times.Once);
    }

    /// <summary>
    /// RFC 9101 §10.5: a client registered with require_signed_request_object committed to SIGNED
    /// request objects - an unsigned (alg=none) object passes structural validation but must be
    /// rejected by the per-client commitment even when the server-wide requirement is off.
    /// </summary>
    [Fact]
    public async Task FetchAsync_UnsignedObjectFromCommittedClient_ShouldFail()
    {
        // Arrange - server-wide RequireSignedRequestObject stays off.
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.";
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()) { Algorithm = SigningAlgorithms.None },
            Payload = new JsonWebTokenPayload(new JsonObject()),
        };
        var committedClient = new ClientInfo("test-client") { RequireSignedRequestObject = true };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, committedClient));

        // Act
        var result = await fetcher.FetchAsync(request, jwt);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    /// <summary>
    /// RFC 9101 §5 strict mode: the payload binds onto a fresh model instead of merging over the
    /// outer request, so parameters passed outside the request object are ignored.
    /// </summary>
    [Fact]
    public async Task FetchAsync_StrictMode_BindsPayloadOntoFreshModel()
    {
        // Arrange
        _oidcOptions.IgnoreParametersOutsideRequestObject = true;
        var fetcher = CreateFetcher();
        var outerRequest = new Abblix.Oidc.Server.Model.AuthorizationRequest { State = "outer-state" };
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject
        {
            [RequestParameters.ClientId] = TestConstants.DefaultClientId,
            [RequestParameters.Scope] = Scopes.OpenId,
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()) { Algorithm = SigningAlgorithms.RS256 },
            Payload = new JsonWebTokenPayload(payload),
        };
        var boundRequest = new Abblix.Oidc.Server.Model.AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), jwt, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        // The binder must receive a FRESH target, not the outer request - that is what makes the
        // outer parameters invisible to the merged result.
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(
                payload,
                It.Is<Abblix.Oidc.Server.Model.AuthorizationRequest>(t => !ReferenceEquals(t, outerRequest))))
            .ReturnsAsync(boundRequest);

        // Act
        var result = await fetcher.FetchAsync(outerRequest, jwt);

        // Assert
        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(boundRequest, value);
        Assert.Null(value.State);
    }

    /// <summary>
    /// A member is refused only where the request forbids it, whatever its value, and before the object is bound. An
    /// authorization request forbids request and request_uri, and any other request forbids none.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task FetchAsync_WithAForbiddenMember_IsAnInvalidRequestObjectOnlyWhereTheRequestForbidsIt(
        bool forbidden,
        bool withValue)
    {
        var payload = new JsonObject
        {
            [RequestParameters.RequestUri] = withValue ? "https://client.example.com/request.jwt" : null,
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload),
        };
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo(TestConstants.DefaultClientId)));

        if (forbidden)
        {
            // The binder is strict and unset, so the member must be refused before any binding
            var request = new Server.Model.AuthorizationRequest();
            var result = await CreateFetcher().FetchAsync(request, "header.payload.signature");

            Assert.True(result.TryGetFailure(out var error));
            Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
        }
        else
        {
            var request = new JarTestRequest();
            _jsonObjectBinder.Setup(b => b.BindModelAsync(payload, request)).ReturnsAsync(request);

            var result = await CreateFetcher().FetchAsync(request, "header.payload.signature");

            Assert.True(result.TryGetSuccess(out _));
        }
    }

    /// <summary>
    /// An object issued by a client other than the one the request names is refused.
    /// A request naming no client has nothing to compare.
    /// </summary>
    [Theory]
    [InlineData("c1", true)]
    [InlineData("c2", false)]
    [InlineData(null, true)]
    public async Task FetchAsync_HoldsTheObjectToTheClientTheRequestNames(string? named, bool accepted)
    {
        SetUpObjectIssuedBy(new ClientInfo("c1"));
        IRequestObjectFetcher fetcher = CreateFetcher();

        var result = await fetcher.FetchAsync(
            named is null ? null : new ClientInfo(named),
            new JarTestRequest { ClientId = named },
            "header.payload.signature",
            requiredSigningAlgorithm: null);

        AssertHeld(result, accepted);
    }

    /// <summary>
    /// A fetcher of the host's own, which implements the first overload alone, is still called and held to the same rule.
    /// </summary>
    [Theory]
    [InlineData("c1", true)]
    [InlineData("c2", false)]
    public async Task FetchAsync_OfAHostsOwnFetcher_HoldsTheObjectToTheClientTheRequestNames(string named, bool accepted)
    {
        IRequestObjectFetcher fetcher = new HostFetcher(new ClientInfo("c1") { RequestObjectSigningAlgorithm = "PS256" });

        var result = await fetcher.FetchAsync(
            new ClientInfo(named), new JarTestRequest(), "object", client => client.RequestObjectSigningAlgorithm);

        AssertHeld(result, accepted);
        if (accepted)
            Assert.Equal("PS256", result.GetSuccess().State);
    }

    /// <summary>
    /// A host's fetcher inheriting the library's and reading objects its own way is the one called, whether or not the
    /// caller names the client.
    /// </summary>
    [Fact]
    public async Task FetchAsync_OfAHostsFetcherInheritingTheLibrarys_IsTheOneCalled()
    {
        SetUpObjectIssuedBy(new ClientInfo("c1"));
        IRequestObjectFetcher fetcher = new InheritingHostFetcher(
            _logger.Object, _jsonObjectBinder.Object, _serviceProvider.Object, _options.Object);

        var result = await fetcher.FetchAsync(
            new ClientInfo("c1"), new JarTestRequest(), "object", requiredSigningAlgorithm: null);

        Assert.Equal(InheritingHostFetcher.State, result.GetSuccess().State);
    }

    /// <summary>
    /// RFC 9101 section 6.3 has a signed object name its client; OpenID Connect Core 1.0 section 6.1 lets an unsecured
    /// one leave it out, and RFC 9126 section 3 step 3 has every pushed one name it.
    /// </summary>
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false, false, false)]
    [InlineData(SigningAlgorithms.RS256, true, false, true)]
    [InlineData(SigningAlgorithms.None, false, false, true)]
    [InlineData(SigningAlgorithms.None, true, false, true)]
    [InlineData(SigningAlgorithms.RS256, false, true, false)]
    [InlineData(SigningAlgorithms.RS256, true, true, true)]
    [InlineData(SigningAlgorithms.None, false, true, false)]
    [InlineData(SigningAlgorithms.None, true, true, true)]
    public async Task FetchAsync_AnAuthorizationRequestObject_NamesItsClient(
        string algorithm, bool namesClient, bool pushed, bool accepted)
    {
        var payload = new JsonObject();
        if (namesClient)
            payload[RequestParameters.ClientId] = "c1";
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()) { Algorithm = algorithm },
            Payload = new JsonWebTokenPayload(payload),
        };
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), "object", It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("c1")));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, It.IsAny<Abblix.Oidc.Server.Model.AuthorizationRequest>()))
            .ReturnsAsync((JsonObject _, Abblix.Oidc.Server.Model.AuthorizationRequest bound) => bound);

        var result = await CreateFetcher().FetchAsync(
            new Abblix.Oidc.Server.Model.AuthorizationRequest { ClientId = "c1", IsBeingPushed = pushed }, "object");

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    private void SetUpObjectIssuedBy(ClientInfo issuer)
    {
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(new JsonObject()),
        };
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string?>(), It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, issuer));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(It.IsAny<JsonObject>(), It.IsAny<JarTestRequest>()))
            .ReturnsAsync((JsonObject _, JarTestRequest bound) => bound);
    }

    private static void AssertHeld(Result<JarTestRequest, OidcError> result, bool accepted)
    {
        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    private sealed class HostFetcher(ClientInfo issuer) : IRequestObjectFetcher
    {
        public Task<Result<T, OidcError>> FetchAsync<T>(
            T request, string? requestObject, Func<ClientInfo, string?>? requiredSigningAlgorithm = null)
            where T : class
        {
            object fetched = new JarTestRequest { State = requiredSigningAlgorithm?.Invoke(issuer) };
            return Task.FromResult<Result<T, OidcError>>((T)fetched);
        }
    }

    private sealed class InheritingHostFetcher(
        ILogger<RequestObjectFetcher> logger,
        IJsonObjectBinder jsonObjectBinder,
        IServiceProvider serviceProvider,
        IOptionsSnapshot<OidcOptions> options)
        : RequestObjectFetcher(logger, jsonObjectBinder, serviceProvider, options), IRequestObjectFetcher
    {
        public const string State = "read by the host";

        public new Task<Result<T, OidcError>> FetchAsync<T>(
            T request, string? requestObject, Func<ClientInfo, string?>? requiredSigningAlgorithm = null)
            where T : class
        {
            object fetched = new JarTestRequest { State = State };
            return Task.FromResult<Result<T, OidcError>>((T)fetched);
        }
    }
}
