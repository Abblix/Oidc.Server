// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using RequestParameters = Abblix.Oidc.Server.Model.AuthorizationRequest.Parameters;

namespace Abblix.Oidc.Server.UnitTests.Features.RequestObject;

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

    private static readonly DateTimeOffset Now = new(2026, 11, 13, 9, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _clock = new(Now);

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
        return new RequestObjectFetcher(_logger.Object, _jsonObjectBinder.Object, _serviceProvider.Object, new Mock<IClientInfoProvider>().Object, _options.Object, _clock);
    }

    private record TestRequest(string ClientId, string RedirectUri, string? State);

    // A request type with wire-named JSON keys, mirroring how real request models bind, so strict
    // RFC 9101 section 6.3 processing can be exercised where parameter names line up with the object's claims.
    private record JarTestRequest
    {
        [JsonPropertyName(RequestParameters.ClientId)] public string? ClientId { get; init; }
        [JsonPropertyName(RequestParameters.State)] public string? State { get; init; }
        [JsonPropertyName(RequestParameters.Request)] public string? Request { get; init; }
    }

    [Fact]
    public async Task FetchAsync_FapiProfileClient_ProcessesStrictlyAndWarnsOnOutsideParameter()
    {
        // The global default stays merge: the FAPI profile alone forces strict for this client
        Assert.False(_oidcOptions.IgnoreParametersOutsideRequestObject);
        _logger.Setup(l => l.IsEnabled(LogLevel.Warning)).Returns(true);
        var fetcher = CreateFetcher();

        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjMSJ9.signature";
        var request = new JarTestRequest { ClientId = "c1", State = "outside-only", Request = jwt };
        var payload = new JsonObject { [RequestParameters.ClientId] = "c1", [RequestParameters.Scope] = Scopes.OpenId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = WithinTheProfileLifetime(payload),
        };
        var fapiClient = new ClientInfo("c1") { SecurityProfile = ClientSecurityProfile.Fapi2 };
        AddressedTo(SingleIssuer.Tenant, token.Payload);

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, fapiClient));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, It.IsAny<JarTestRequest>()))
            .ReturnsAsync((JsonObject _, JarTestRequest bound) => bound);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.NotSame(request, value);
        Assert.Null(value.State);
        _logger.Verify(
            l => l.Log(
                LogLevel.Warning,
                It.Is<EventId>(e => e.Id == LogEvents.Misc.RequestObjectFetcher.ParametersOutsideRequestObjectIgnored),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task FetchAsync_UnprofiledClientAtFapiTenant_ProcessesStrictly()
    {
        Assert.False(_oidcOptions.IgnoreParametersOutsideRequestObject);
        var fetcher = CreateFetcher();

        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjMSJ9.signature";
        var request = new JarTestRequest { ClientId = "c1", State = "outside-only", Request = jwt };
        var payload = new JsonObject { [RequestParameters.ClientId] = "c1", [RequestParameters.Scope] = Scopes.OpenId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = WithinTheProfileLifetime(payload),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("c1")));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, It.IsAny<JarTestRequest>()))
            .ReturnsAsync((JsonObject _, JarTestRequest bound) => bound);

        var fapiTenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant();
        AddressedTo(fapiTenant, token.Payload);
        var result = await fetcher.FetchAsync(fapiTenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.NotSame(request, value);
        Assert.Null(value.State);
    }

    [Fact]
    public async Task FetchAsync_WithNullRequestObject_ShouldReturnOriginalRequest()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, "state123");

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, null, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    [Fact]
    public async Task FetchAsync_WithEmptyRequestObject_ShouldReturnOriginalRequest()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, string.Empty, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    [Fact]
    public async Task FetchAsync_WithValidJwtAndSuccessfulBinding_ShouldReturnBoundRequest()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync(boundRequest);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, originalRequest, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(boundRequest, value);
        Assert.Equal("newstate", value.State);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task FetchAsync_WithAForbiddenMember_IsAnInvalidRequestObjectOnlyWhereTheCallerForbidsIt(
        bool forbidden,
        bool withValue)
    {
        var fetcher = CreateFetcher();
        var originalRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject
        {
            [RequestParameters.ClientId] = TestConstants.DefaultClientId,
            [RequestParameters.RequestUri] = withValue ? "https://client.example.com/request.jwt" : null,
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync(originalRequest);

        var result = await fetcher.FetchAsync(
            SingleIssuer.Tenant, null, originalRequest, jwt, null,
            forbidden ? [RequestParameters.Request, RequestParameters.RequestUri] : [], _ => null);

        if (forbidden)
        {
            Assert.True(result.TryGetFailure(out var error));
            Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
            _jsonObjectBinder.Verify(
                b => b.BindModelAsync(It.IsAny<JsonObject>(), It.IsAny<TestRequest>()), Times.Never);
        }
        else
        {
            Assert.True(result.TryGetSuccess(out _));
        }
    }

    [Fact]
    public async Task FetchAsync_WithValidJwtButBindingFails_ShouldReturnError()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync((TestRequest?)null);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, originalRequest, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithAMemberOfTheWrongShape_IsAnInvalidRequestObject()
    {
        var fetcher = CreateFetcher();
        var originalRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJtYXhfYWdlIjotMX0.signature";
        var payload = new JsonObject { [RequestParameters.MaxAge] = -1 };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ThrowsAsync(new JsonException("negative seconds"));

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, originalRequest, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    private async Task<Result<AuthorizationRequest, OidcError>> FetchWithUiLocales(JsonNode uiLocales)
    {
        var fetcher = new RequestObjectFetcher(_logger.Object, new JsonSerializationBinder(), _serviceProvider.Object,
            new Mock<IClientInfoProvider>().Object, _options.Object, _clock);
        var originalRequest = new AuthorizationRequest { ClientId = TestConstants.DefaultClientId };
        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJ1aV9sb2NhbGVzIjoiISJ9.signature";
        var payload = new JsonObject { [RequestParameters.UiLocales] = uiLocales };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo(TestConstants.DefaultClientId)));

        return await fetcher.FetchAsync(SingleIssuer.Tenant, null, originalRequest, jwt, null, [], _ => null);
    }

    [Fact]
    public async Task FetchAsync_WithAUiLocaleNoCultureCanCarry_IsAnInvalidRequestObject()
    {
        var result = await FetchWithUiLocales(JsonValue.Create("en !"));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    // OpenID Connect Core 1.0 sections 3.1.2.1 and 6.1: ui_locales is a space-separated string of language tags
    [Fact]
    public async Task FetchAsync_WithUiLocalesAsASpaceSeparatedString_ReadsEveryTag()
    {
        var result = await FetchWithUiLocales(JsonValue.Create("en fr-CA"));

        Assert.True(result.TryGetSuccess(out var request));
        Assert.Equal(["en", "fr-CA"], request.UiLocales!.Select(culture => culture.Name));
    }

    [Fact]
    public async Task FetchAsync_WithRequestObjectAlgorithmMismatch_ShouldReturnError()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        // The binder is a strict mock with no setup, so the alg pin must reject before any binding
        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, client => client.RequestObjectSigningAlgorithm, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithMatchingRequestObjectAlgorithm_ShouldSucceed()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, client => client.RequestObjectSigningAlgorithm, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    [Fact]
    public async Task FetchAsync_WithInvalidJwt_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "invalid.jwt.token";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Invalid JWT format");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithRequireSignedRequestObject_ShouldPassCorrectValidationOptions()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .Callback<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, System.Collections.Generic.IReadOnlySet<string>?, ValidationOptions>((_, _, _, _, _, _, options) => capturedOptions = options)
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.NotNull(capturedOptions);
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.RequireSignedTokens));
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.ValidateIssuerSigningKey));
    }

    [Fact]
    public async Task FetchAsync_WithoutRequireSignedRequestObject_ShouldPassCorrectValidationOptions()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .Callback<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, System.Collections.Generic.IReadOnlySet<string>?, ValidationOptions>((_, _, _, _, _, _, options) => capturedOptions = options)
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.NotNull(capturedOptions);
        Assert.False(capturedOptions.Value.HasFlag(ValidationOptions.RequireSignedTokens));
        Assert.True(capturedOptions.Value.HasFlag(ValidationOptions.ValidateIssuerSigningKey));
    }

    [Fact]
    public async Task FetchAsync_ShouldCreateServiceScope()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        _serviceScopeFactory.Verify(f => f.CreateScope(), Times.Once);
        _scopedServiceProvider.Verify(sp => sp.GetService(typeof(IClientJwtValidator)), Times.Once);
    }

    [Fact]
    public async Task FetchAsync_ShouldDisposeServiceScope()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        _serviceScope.Verify(s => s.Dispose(), Times.Once);
    }

    [Fact]
    public async Task FetchAsync_MultipleSequentialCalls_ShouldWork()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync((TenantDefinition _, ClientInfo? _, IClientInfoProvider _, string jwt, TokenTypePolicy _, System.Collections.Generic.IReadOnlySet<string>? _, ValidationOptions _) =>
            {
                var token = jwt == jwt1 ? token1 : token2;
                return new ValidJsonWebToken(token, new ClientInfo("test-client"));
            });

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(It.IsAny<JsonObject>(), It.IsAny<TestRequest>()))
            .ReturnsAsync((JsonObject _, TestRequest req) => req);

        var result1 = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request1, jwt1, null, [], _ => null);
        var result2 = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request2, jwt2, null, [], _ => null);

        Assert.True(result1.TryGetSuccess(out _));
        Assert.True(result2.TryGetSuccess(out _));
        _serviceScopeFactory.Verify(f => f.CreateScope(), Times.Exactly(2));
    }

    [Fact]
    public async Task FetchAsync_WithExpiredJwt_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.expired.signature";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Token has expired");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithInvalidSignature_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.payload.badsignature";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Invalid signature");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithComplexPayload_ShouldBindCorrectly()
    {
        var fetcher = CreateFetcher();
        var originalRequest = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJSUzI1NiJ9.complex.signature";
        var payload = new JsonObject
        {
            [RequestParameters.ClientId] = TestConstants.DefaultClientId,
            [RequestParameters.RedirectUri] = "https://new.example.com/callback",
            [RequestParameters.State] = "complex_state_123",
            [RequestParameters.Nonce] = "nonce_value",
            [RequestParameters.ResponseType] = ResponseTypes.Code
        };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };
        var boundRequest = new TestRequest(TestConstants.DefaultClientId, "https://new.example.com/callback", "complex_state_123");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, originalRequest))
            .ReturnsAsync(boundRequest);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, originalRequest, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("complex_state_123", value.State);
        Assert.Equal("https://new.example.com/callback", value.RedirectUri);
    }

    [Fact]
    public async Task FetchAsync_WithValidJwt_ShouldLogRequestObject()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(true);
    }

    [Fact]
    public async Task FetchAsync_WithMalformedJwt_ShouldReturnError()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "this.is.not.a.valid.jwt.structure";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Malformed JWT");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    [Fact]
    public async Task FetchAsync_WithMinimalPayload_ShouldWork()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        // JWT with empty payload
        var jwt = "eyJhbGciOiJub25lIn0.e30.";
        var payload = new JsonObject();
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = new JsonWebTokenPayload(payload)
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(request);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(request, value);
    }

    [Fact]
    public async Task FetchAsync_WithDifferentRequestType_ShouldWork()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(boundRequest);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("openid profile", value.Scope);
    }

    // OpenID certification test oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported relies on it
    [Fact]
    public async Task FetchAsync_WithUnsignedJwtWhenNotRequired_ShouldSucceed()
    {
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), unsignedJwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, request))
            .ReturnsAsync(boundRequest);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, unsignedJwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal("test_state", value.State);

        _jwtValidator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), unsignedJwt,
                It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.Is<ValidationOptions>(opts => !opts.HasFlag(ValidationOptions.RequireSignedTokens))),
            Times.Once);
    }

    [Fact]
    public async Task FetchAsync_WithUnsignedJwtWhenRequired_ShouldFail()
    {
        _oidcOptions.RequireSignedRequestObject = true;
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);

        // Unsigned JWT with alg=none
        var unsignedJwt = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.";
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Unsigned tokens are not allowed");

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), unsignedJwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, unsignedJwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);

        _jwtValidator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), unsignedJwt,
                It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.Is<ValidationOptions>(opts => opts.HasFlag(ValidationOptions.RequireSignedTokens))),
            Times.Once);
    }

    // RFC 9101 section 10.5: a client registered with require_signed_request_object is committed to signed objects
    [Fact]
    public async Task FetchAsync_UnsignedObjectFromCommittedClient_ShouldFail()
    {
        // Server-wide RequireSignedRequestObject stays off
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, committedClient));

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    // FAPI 1.0 Part 2 section 5.2.2 requires "a JWS signed JWT request object", and section 8.6 rules out "none"
    [Fact]
    public async Task FetchAsync_UnsignedObjectFromFapi1AdvancedClient_ShouldFail()
    {
        var fetcher = CreateFetcher();
        var request = new TestRequest(TestConstants.DefaultClientId, TestConstants.DefaultRedirectUri.OriginalString, null);
        var jwt = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.";
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()) { Algorithm = SigningAlgorithms.None },
            Payload = WithinTheProfileLifetime(new JsonObject()),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, Fapi1AdvancedClient));

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    // FAPI 1.0 Part 2 section 5.2.2: "shall only use the parameters included in the signed request object"
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, ClientSecurityProfile.None, null)]
    [InlineData(null, ClientSecurityProfile.Fapi1Advanced, null)]
    [InlineData(null, ClientSecurityProfile.None, "outside-only")]
    public async Task FetchAsync_Fapi1Advanced_UsesOnlyTheRequestObject(
        ClientSecurityProfile? clientProfile,
        ClientSecurityProfile tenantProfile,
        string? expectedState)
    {
        Assert.False(_oidcOptions.IgnoreParametersOutsideRequestObject);
        var fetcher = CreateFetcher();
        var tenant = new TestIssuer { DefaultSecurityProfile = tenantProfile }.ToTenant();

        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjMSJ9.signature";
        var request = new JarTestRequest { ClientId = "c1", State = "outside-only", Request = jwt };
        var payload = new JsonObject { [RequestParameters.ClientId] = "c1", [RequestParameters.Scope] = Scopes.OpenId };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()) { Algorithm = SigningAlgorithms.PS256 },
            Payload = AddressedTo(tenant, WithinTheProfileLifetime(payload)),
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("c1") { SecurityProfile = clientProfile }));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(payload, It.IsAny<JarTestRequest>()))
            .ReturnsAsync((JsonObject _, JarTestRequest bound) => bound);

        var result = await fetcher.FetchAsync(tenant, null, request, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Equal(expectedState, value.State);
    }

    private static ClientInfo Fapi1AdvancedClient
        => new("c1") { SecurityProfile = ClientSecurityProfile.Fapi1Advanced };

    // FAPI 1.0 Part 2 section 5.2.2: aud is, or is an array containing, the OP's Issuer Identifier
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, true)]
    public async Task FetchAsync_Fapi1AdvancedClient_RequestObjectAudience(
        bool namesTheIssuer, bool namesTheEndpoint, bool accepted)
    {
        var tenant = SingleIssuer.Tenant;
        var payload = WithinTheProfileLifetime(NamingItsScope());
        payload.Audiences = new[]
            {
                namesTheIssuer ? tenant.Issuer.OriginalString : null,
                namesTheEndpoint ? new Uri(tenant.Issuer, "connect/authorize").OriginalString : null,
            }
            .OfType<string>()
            .ToArray();

        var result = await Fetch(Fapi1AdvancedClient, tenant, payload);

        if (accepted)
            Assert.True(result.TryGetSuccess(out _));
        else
            AssertInvalidRequestObject(result);
    }

    // The audience and lifetime rules of FAPI 2.0 Message Signing section 5.3.1 do not bind the Security Profile
    [Fact]
    public async Task FetchAsync_Fapi2Client_RequestObjectWithoutAudienceOrLifetime_Passes()
    {
        Assert.True((await Fetch(Fapi2Client, SingleIssuer.Tenant, new JsonWebTokenPayload(NamingItsScope())))
            .TryGetSuccess(out _));
    }

    // RFC 9101 section 4 only says aud SHOULD name the server, so it is enforced only where a profile requires it
    [Fact]
    public async Task FetchAsync_UnprofiledClient_RequestObjectWithoutAudience_Passes()
    {
        var result = await Fetch(new ClientInfo("c1"), SingleIssuer.Tenant, WithinTheProfileLifetime(new JsonObject()));

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task FetchAsync_StrictMode_BindsPayloadOntoFreshModel()
    {
        _oidcOptions.IgnoreParametersOutsideRequestObject = true;
        var fetcher = CreateFetcher();
        var outerRequest = new Abblix.Oidc.Server.Model.AuthorizationRequest { State = "outer-state" };
        var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjbGllbnQxIn0.signature";
        var payload = new JsonObject { [RequestParameters.ClientId] = TestConstants.DefaultClientId, [RequestParameters.Scope] = Scopes.OpenId };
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
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        // The binder must receive a FRESH target, not the outer request - that is what makes the
        // outer parameters invisible to the merged result.
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(
                payload,
                It.Is<Abblix.Oidc.Server.Model.AuthorizationRequest>(t => !ReferenceEquals(t, outerRequest))))
            .ReturnsAsync(boundRequest);

        var result = await fetcher.FetchAsync(SingleIssuer.Tenant, null, outerRequest, jwt, null, [], _ => null);

        Assert.True(result.TryGetSuccess(out var value));
        Assert.Same(boundRequest, value);
        Assert.Null(value.State);
    }

    // FAPI 2.0 Message Signing section 5.3.1: the longest lifetime a request object may claim, and nbf's furthest past
    private static readonly TimeSpan ProfileLifetime = TimeSpan.FromMinutes(60);

    private static readonly TimeSpan OrdinaryLifetime = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan OneSecond = TimeSpan.FromSeconds(1);

    private static JsonWebTokenPayload WithinTheProfileLifetime(JsonObject payload)
        => WithLifetime(payload, Now, Now + OrdinaryLifetime);

    private static JsonWebTokenPayload WithLifetime(JsonObject payload, DateTimeOffset? notBefore, DateTimeOffset? expiresAt)
        => new(payload) { NotBefore = notBefore, ExpiresAt = expiresAt };

    private Task<Result<JarTestRequest, OidcError>> FetchWithLifetime(
        ClientInfo client,
        TenantDefinition tenant,
        DateTimeOffset? notBefore,
        DateTimeOffset? expiresAt)
        => Fetch(client, tenant, AddressedTo(tenant, WithLifetime(NamingItsScope(), notBefore, expiresAt)));

    private static JsonWebTokenPayload AddressedTo(TenantDefinition tenant, JsonWebTokenPayload payload)
    {
        payload.Audiences = [tenant.Issuer.OriginalString];
        return payload;
    }

    // The validator passes the object as valid, so whatever is refused is refused by the fetcher itself
    private async Task<Result<JarTestRequest, OidcError>> Fetch(
        ClientInfo client,
        TenantDefinition tenant,
        JsonWebTokenPayload payload)
    {
        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjMSJ9.signature";
        var request = new JarTestRequest { ClientId = TestConstants.DefaultClientId, Request = jwt };
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject()),
            Payload = payload,
        };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, client));
        _jsonObjectBinder
            .Setup(b => b.BindModelAsync(It.IsAny<JsonObject>(), It.IsAny<JarTestRequest>()))
            .ReturnsAsync((JsonObject _, JarTestRequest bound) => bound);

        return await CreateFetcher().FetchAsync(tenant, null, request, jwt, null, [], _ => null);
    }

    private static ClientInfo Fapi2Client => new("c1") { SecurityProfile = ClientSecurityProfile.Fapi2 };

    private static JsonObject NamingItsScope() => new() { [RequestParameters.Scope] = Scopes.OpenId };

    private static TenantDefinition Fapi1AdvancedTenant
        => new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant();

    private static void AssertInvalidRequestObject(Result<JarTestRequest, OidcError> result)
    {
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequestObject, error.Error);
    }

    // FAPI 1.0 Part 2 section 5.2.2 requires nbf and exp claims, which RFC 9101 does not
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task FetchAsync_Fapi1AdvancedClient_RequestObjectMissingNbfOrExp_IsInvalid(bool carriesNbf, bool carriesExp)
    {
        var result = await FetchWithLifetime(
            Fapi1AdvancedClient,
            SingleIssuer.Tenant,
            carriesNbf ? Now : null,
            carriesExp ? Now + OrdinaryLifetime : null);

        AssertInvalidRequestObject(result);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task FetchAsync_Fapi1AdvancedClient_ExpAgainstSixtyMinutesAfterNbf(bool oneSecondOver, bool accepted)
    {
        var expiresAt = Now + ProfileLifetime + (oneSecondOver ? OneSecond : TimeSpan.Zero);

        var result = await FetchWithLifetime(Fapi1AdvancedClient, SingleIssuer.Tenant, Now, expiresAt);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertInvalidRequestObject(result);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task FetchAsync_Fapi1AdvancedClient_NbfAgainstSixtyMinutesInThePast(bool oneSecondOver, bool accepted)
    {
        var notBefore = Now - ProfileLifetime - (oneSecondOver ? OneSecond : TimeSpan.Zero);

        var result = await FetchWithLifetime(Fapi1AdvancedClient, SingleIssuer.Tenant, notBefore, notBefore + OrdinaryLifetime);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
        if (!accepted)
            AssertInvalidRequestObject(result);
    }

    [Fact]
    public async Task FetchAsync_UnprofiledClientAtFapiTenant_RequestObjectWithoutExp_IsInvalid()
    {
        var result = await FetchWithLifetime(new ClientInfo("c1"), Fapi1AdvancedTenant, Now, null);

        AssertInvalidRequestObject(result);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FetchAsync_UnprofiledClient_LifetimeIsNotBounded(bool carriesALongLifetime)
    {
        var result = await FetchWithLifetime(
            new ClientInfo("c1"),
            SingleIssuer.Tenant,
            carriesALongLifetime ? Now - ProfileLifetime - ProfileLifetime : null,
            carriesALongLifetime ? Now + ProfileLifetime : null);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task FetchAsync_Fapi1AdvancedClient_UnreadableNbf_IsInvalid()
    {
        const string jwt = "eyJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJjMSJ9.signature";
        var request = new JarTestRequest { ClientId = TestConstants.DefaultClientId, Request = jwt };
        var payload = WithLifetime(new JsonObject(), null, Now + OrdinaryLifetime);
        payload.Json[JwtClaimTypes.NotBefore] = "not-a-timestamp";
        var token = new JsonWebToken { Header = new JsonWebTokenHeader(new JsonObject()), Payload = payload };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), jwt, It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, Fapi1AdvancedClient));

        AssertInvalidRequestObject(await CreateFetcher().FetchAsync(SingleIssuer.Tenant, null, request, jwt, null, [], _ => null));
    }

    // Under strict processing the object is the whole request (RFC 9101 section 6.3), so it names no scope, and
    // RFC 6749 section 3.3 lets the server refuse that rather than default it
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, false, null, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, false, "", false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, false, Scopes.OpenId, true)]
    [InlineData(ClientSecurityProfile.Fapi2, false, null, false)]
    [InlineData(null, true, null, false)]
    [InlineData(null, false, null, true)]
    public async Task FetchAsync_StrictProcessing_RefusesAnObjectNamingNoScope(
        ClientSecurityProfile? profile, bool strictByHost, string? scope, bool accepted)
    {
        _oidcOptions.IgnoreParametersOutsideRequestObject = strictByHost;
        var payload = new JsonObject();
        if (scope is not null)
            payload[IanaClaimTypes.Scope] = scope;

        var result = await Fetch(
            new ClientInfo("c1") { SecurityProfile = profile },
            SingleIssuer.Tenant,
            AddressedTo(SingleIssuer.Tenant, WithinTheProfileLifetime(payload)));

        if (accepted)
            Assert.True(result.TryGetSuccess(out _));
        else
            AssertInvalidRequestObject(result);
    }
}
