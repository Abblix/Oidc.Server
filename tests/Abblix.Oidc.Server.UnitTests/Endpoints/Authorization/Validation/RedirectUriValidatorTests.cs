// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class RedirectUriValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private const string RegisteredUri = "https://client.example.com/callback";
    private const string RegisteredUri2 = "https://client.example.com/callback2";

    private readonly Mock<ILogger<RedirectUriValidator>> _logger;
    private readonly RedirectUriValidator _validator;

    public RedirectUriValidatorTests()
    {
        _logger = new Mock<ILogger<RedirectUriValidator>>();
        _logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        _validator = new RedirectUriValidator(_logger.Object);
    }

    // A native client, which may redirect to https, a private-use scheme and http on a loopback host.
    private static AuthorizationValidationContext CreateContext(
        Uri? redirectUri,
        params Uri[] registeredUris)
        => CreateContextFor(ApplicationTypes.Native, redirectUri, registeredUris);

    private static AuthorizationValidationContext CreateContextFor(
        string applicationType,
        Uri? redirectUri,
        params Uri[] registeredUris)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = redirectUri,
            Scope = [Scopes.OpenId],
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            ApplicationType = applicationType,
            RedirectUris = registeredUris,
        };

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
            ResponseMode = ResponseModes.Query,
        };
    }

    [Fact]
    public async Task ValidateAsync_WithExactMatchingUri_ShouldSucceed()
    {
        var redirectUri = new Uri(RegisteredUri);
        var context = CreateContext(redirectUri, redirectUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithUnregisteredUri_ShouldReturnError()
    {
        var redirectUri = new Uri("https://attacker.example.com/steal");
        var registeredUri = new Uri(RegisteredUri);
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("not valid", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Null(context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithNullRedirectUri_ShouldReturnError()
    {
        var registeredUri = new Uri(RegisteredUri);
        var context = CreateContext(null, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Null(context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleRegisteredUris_ShouldAcceptMatchingOne()
    {
        var redirectUri = new Uri(RegisteredUri2);
        var registeredUri1 = new Uri(RegisteredUri);
        var registeredUri2 = new Uri(RegisteredUri2);
        var context = CreateContext(redirectUri, registeredUri1, registeredUri2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithQueryParameters_RequiresExactMatch()
    {
        var registeredUri = new Uri("https://client.example.com/callback?param=value");
        var redirectUri = new Uri("https://client.example.com/callback?param=value");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentQueryParameters_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback?param=value1");
        var redirectUri = new Uri("https://client.example.com/callback?param=value2");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithAdditionalQueryParameters_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback");
        var redirectUri = new Uri("https://client.example.com/callback?extra=param");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // RFC 6749 section 3.1.2: "The endpoint URI MUST NOT include a fragment component."
    // A fragment the registered URI lacks is refused, and so is user information it lacks.
    [Theory]
    [InlineData("https://client.example.com/callback", "https://client.example.com/callback#section2")]
    [InlineData("https://client.example.com/callback#section1", "https://client.example.com/callback#section2")]
    [InlineData("https://client.example.com/callback", "https://user@client.example.com/callback")]
    public async Task ValidateAsync_WithFragmentOrUserInfo_ShouldReturnError(string registered, string requested)
    {
        var context = CreateContext(new Uri(requested), new Uri(registered));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentPathCasing_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback");
        var redirectUri = new Uri("https://client.example.com/Callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // RFC 9700 section 4.1.3 requires "Simple String Comparison" (RFC 3986 section 6.2.1), so a spelling that
    // normalizes to the registered URI is not it. On loopback only the port may differ (RFC 8252 section 7.3).
    [Theory]
    [InlineData("https://client.example.com/callback", "https://CLIENT.EXAMPLE.COM/callback")]
    [InlineData("https://client.example.com/callback", "HTTPS://client.example.com/callback")]
    [InlineData("https://client.example.com/callback", "https://client.example.com:443/callback")]
    [InlineData("https://client.example.com:443/callback", "https://client.example.com/callback")]
    [InlineData("https://client.example.com/~user", "https://client.example.com/%7Euser")]
    [InlineData("https://client.example.com/callback", "https://client.example.com/a/../callback")]
    [InlineData("http://[::1]:61023/oauth2redirect", "http://[0:0:0:0:0:0:0:1]:61024/oauth2redirect")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.1:51005/oauth2REDIRECT")]
    public async Task ValidateAsync_ASpellingNormalizedToTheRegisteredUri_ShouldReturnError(
        string registered, string requested)
    {
        var context = CreateContext(new Uri(requested), new Uri(registered));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentScheme_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback");
        var redirectUri = new Uri("http://client.example.com/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentPort_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com:443/callback");
        var redirectUri = new Uri("https://client.example.com:8443/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithTrailingSlashDifference_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback");
        var redirectUri = new Uri("https://client.example.com/callback/");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentPath_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback");
        var redirectUri = new Uri("https://client.example.com/different");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithAdditionalPathSegments_ShouldReturnError()
    {
        var registeredUri = new Uri("https://client.example.com/callback");
        var redirectUri = new Uri("https://client.example.com/callback/extra");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithLocalhostUri_ShouldSucceed()
    {
        var redirectUri = new Uri("http://localhost:8080/callback");
        var registeredUri = new Uri("http://localhost:8080/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    // RFC 8252 section 7.2: native apps may use private-use URI schemes.
    [Fact]
    public async Task ValidateAsync_WithCustomScheme_ShouldSucceed()
    {
        var redirectUri = new Uri("com.example.app:/callback");
        var registeredUri = new Uri("com.example.app:/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithNoRegisteredUris_ShouldReturnError()
    {
        var redirectUri = new Uri(RegisteredUri);
        var context = CreateContext(redirectUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetValidRedirectUri()
    {
        var redirectUri = new Uri(RegisteredUri);
        var context = CreateContext(redirectUri, redirectUri);
        Assert.Null(context.ValidRedirectUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.ValidRedirectUri);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_OnFailure_ShouldNotSetValidRedirectUri()
    {
        var redirectUri = new Uri("https://attacker.example.com/steal");
        var registeredUri = new Uri(RegisteredUri);
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Null(context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidUri_ShouldLogWarning()
    {
        var redirectUri = new Uri("https://attacker.example.com/steal");
        var registeredUri = new Uri(RegisteredUri);
        var context = CreateContext(redirectUri, registeredUri);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _logger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains("invalid")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithEncodedCharacters_ShouldSucceed()
    {
        var redirectUri = new Uri("https://client.example.com/callback?param=value%20with%20spaces");
        var registeredUri = new Uri("https://client.example.com/callback?param=value%20with%20spaces");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 8252 section 8.3: loopback IP redirect URIs are for native apps.
    [Fact]
    public async Task ValidateAsync_WithLoopbackIPv4_ShouldSucceed()
    {
        var redirectUri = new Uri("http://127.0.0.1:8080/callback");
        var registeredUri = new Uri("http://127.0.0.1:8080/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithLoopbackIPv6_ShouldSucceed()
    {
        var redirectUri = new Uri("http://[::1]:8080/callback");
        var registeredUri = new Uri("http://[::1]:8080/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 8252 section 7.3 and RFC 9700 section 4.1.3 allow any port on a loopback redirect, "localhost" too,
    // as a desktop app takes a free one at sign-in. RFC 8252 section 8.4 keeps the rest exact.
    [Theory]
    [InlineData("http://localhost/callback", "http://localhost:53111/callback")]
    [InlineData("http://localhost:51004/oauth2redirect", "http://localhost:51005/oauth2redirect")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.1:51005/oauth2redirect")]
    [InlineData("http://[::1]:61023/oauth2redirect", "http://[::1]:61024/oauth2redirect")]
    [InlineData("http://127.0.0.1/oauth2redirect", "http://127.0.0.1:51005/oauth2redirect")]
    [InlineData("http://[::1]/oauth2redirect", "http://[::1]:61024/oauth2redirect")]
    public async Task ValidateAsync_LoopbackWithAnotherPort_ShouldSucceed(string registered, string requested)
    {
        var redirectUri = new Uri(requested);
        var context = CreateContext(redirectUri, new Uri(registered));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    // Apps binding either IPv4 or IPv6 register both literals, so the loopback rule must survive other URIs
    // in the list (RFC 8252 section 7.3).
    [Fact]
    public async Task ValidateAsync_LoopbackIpAmongSeveralRegistered_AcceptsAnotherPort()
    {
        var redirectUri = new Uri("http://[::1]:61024/oauth2redirect");
        var context = CreateContext(
            redirectUri,
            new Uri(RegisteredUri),
            new Uri("http://127.0.0.1:51004/oauth2redirect"),
            new Uri("http://[::1]:61023/oauth2redirect"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(redirectUri, context.ValidRedirectUri);
    }

    // Only the port is free (RFC 8252 section 8.4), and section 7.3 covers neither another 127.x address
    // nor an https loopback URI.
    [Theory]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.1:51005/other")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.2:51005/oauth2redirect")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "https://127.0.0.1:51005/oauth2redirect")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.1:51005/oauth2redirect?next=1")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://[::1]:51005/oauth2redirect")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://user@127.0.0.1:51005/oauth2redirect")]
    [InlineData("http://127.0.0.1:51004/oauth2redirect", "http://127.0.0.1:51005/oauth2redirect#done")]
    [InlineData("http://127.0.0.2:51004/oauth2redirect", "http://127.0.0.2:51005/oauth2redirect")]
    [InlineData("http://localhost/callback", "http://localhost:53111/other")]
    [InlineData("http://localhost/callback", "http://127.0.0.1:53111/callback")]
    [InlineData("http://localhost/callback", "https://localhost:53111/callback")]
    [InlineData("http://localhost/callback", "http://localhost:53111/callback?next=1")]
    [InlineData("http://localhost/callback", "http://localhost.:53111/callback")]
    [InlineData("https://localhost/callback", "https://localhost:53111/callback")]
    [InlineData("https://127.0.0.1:51004/oauth2redirect", "https://127.0.0.1:51005/oauth2redirect")]
    public async Task ValidateAsync_LoopbackWithAnotherComponent_ShouldReturnError(string registered, string requested)
    {
        var context = CreateContext(new Uri(requested), new Uri(registered));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Null(context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_WithInternationalDomainName_ShouldSucceed()
    {
        var redirectUri = new Uri("https://παράδειγμα.example.com/callback");
        var registeredUri = new Uri("https://παράδειγμα.example.com/callback");
        var context = CreateContext(redirectUri, registeredUri);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // FAPI 1.0 Part 1 section 5.2.2, taken in by Part 2 section 5.2.2, requires an exact redirect_uri match and
    // the https scheme, so the loopback port allowance of RFC 8252 section 7.3 does not apply.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, "http://127.0.0.1:8080/cb", "http://127.0.0.1:8080/cb", false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, "https://127.0.0.1:8443/cb", "https://127.0.0.1:9443/cb", false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, "https://127.0.0.1:8443/cb", "https://127.0.0.1:8443/cb", true)]
    [InlineData(null, "http://127.0.0.1:8080/cb", "http://127.0.0.1:9090/cb", true)]
    public async Task ValidateAsync_Fapi1Advanced_RequiresAnExactHttpsRedirectUri(
        ClientSecurityProfile? profile, string registered, string requested, bool accepted)
    {
        var context = CreateContext(new Uri(requested), new Uri(registered));
        context.ClientInfo.SecurityProfile = profile;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
    }

    // A host's own client store never met the settings check, so the endpoint holds redirect URIs to the same
    // rule: a web client redirects only to https (RFC 9700 section 2.6, RFC 8252 section 7.1).
    [Theory]
    [InlineData(ApplicationTypes.Web, "http://client.example.com/callback", false)]
    [InlineData(ApplicationTypes.Web, "http://127.0.0.1:8080/callback", false)]
    [InlineData(ApplicationTypes.Web, "http://localhost:8080/callback", false)]
    [InlineData(ApplicationTypes.Web, "com.example.app:/callback", false)]
    [InlineData(ApplicationTypes.Web, "https://client.example.com/callback", true)]
    [InlineData(ApplicationTypes.Native, "http://127.0.0.1:8080/callback", true)]
    [InlineData(ApplicationTypes.Native, "http://client.example.com/callback", false)]
    [InlineData(ApplicationTypes.Native, "myapp:/callback", false)]
    public async Task ValidateAsync_ARegisteredRedirectUri_IsHeldToTheSchemesOfItsClientType(
        string applicationType, string uri, bool accepted)
    {
        var context = CreateContextFor(applicationType, new Uri(uri), new Uri(uri));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
    }

    // RFC 6749 section 3.1.2: the redirection endpoint URI MUST NOT include a fragment, also for a client
    // the host's own store supplies.
    [Theory]
    [InlineData(ApplicationTypes.Web, "https://client.example.com/callback#section")]
    [InlineData(ApplicationTypes.Native, "http://127.0.0.1:8080/callback#section")]
    public async Task ValidateAsync_ARegisteredRedirectUriWithAFragment_IsRefused(string applicationType, string uri)
    {
        var context = CreateContextFor(applicationType, new Uri(uri), new Uri(uri));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
        Assert.Null(context.ValidRedirectUri);
    }

    // RFC 8252 section 7.3 allows the port to vary for native apps only, so a web client gets no allowance.
    [Theory]
    [InlineData("http://localhost/callback", "http://localhost:53111/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:53111/callback")]
    public async Task ValidateAsync_WebClientLoopbackWithAnotherPort_IsRefused(string registered, string requested)
    {
        var context = CreateContextFor(ApplicationTypes.Web, new Uri(requested), new Uri(registered));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
        Assert.Null(context.ValidRedirectUri);
    }

    // A request object binds redirect_uri without the model validation that rejects a relative one,
    // so it must be refused here rather than fail on reading its scheme.
    [Fact]
    public async Task ValidateAsync_Fapi1Advanced_ARelativeRedirectUri_IsRefused()
    {
        var context = CreateContext(new Uri("callback", UriKind.Relative), new Uri(RegisteredUri));
        context.ClientInfo.SecurityProfile = ClientSecurityProfile.Fapi1Advanced;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 4.1.1: redirect_uri is "OPTIONAL if only one redirect URI is
    // registered for this client".
    [Fact]
    public async Task ValidateAsync_OAuthRequestWithoutRedirectUri_OneRegistered_IsServedAtIt()
    {
        var registered = new Uri(RegisteredUri);
        var context = CreateContext(null, registered);
        context.Request = context.Request with { Scope = ["api"] };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(registered, context.ValidRedirectUri);
        Assert.Equal(registered, context.Request.RedirectUri);
        Assert.True(context.Request.ClientNamedNoRedirectUri);
    }

    // offline_access is judged before the flow type is settled, by the scope served. Alone, it is ignored unless
    // prompt=consent comes from a client that may get refresh tokens (OpenID Connect Core 1.0 section 11).
    [Theory]
    [InlineData(new[] { Scopes.Profile, Scopes.OfflineAccess }, null, false, true)]
    [InlineData(new[] { Scopes.OpenId, Scopes.OfflineAccess }, null, false, false)]
    [InlineData(new string[0], new[] { Scopes.Profile, Scopes.OfflineAccess }, false, true)]
    [InlineData(new string[0], new[] { Scopes.OpenId, Scopes.OfflineAccess }, false, false)]
    [InlineData(new[] { Scopes.OfflineAccess }, new[] { Scopes.OpenId }, false, false)]
    [InlineData(new[] { Scopes.OfflineAccess }, new[] { Scopes.OpenId }, true, true)]
    public async Task ValidateAsync_RequestWithoutRedirectUri_AndOfflineAccess_IsJudgedByTheOpenIdScope(
        string[] named, string[]? defaultScope, bool promptConsent, bool served)
    {
        var registered = new Uri(RegisteredUri);
        var context = CreateContext(null, registered);
        context.Request = context.Request with
        {
            Scope = named,
            Prompt = promptConsent ? [Prompts.Consent] : null,
        };
        context.ClientInfo.DefaultScope = defaultScope;
        context.ClientInfo.AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];
        context.ClientInfo.OfflineAccess = OfflineAccess.ConsentRequired;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(served, result == null);
        Assert.Equal(served ? registered : null, context.ValidRedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_RequestNamingItsRedirectUri_IsNotMarkedAsNamingNone()
    {
        var registered = new Uri(RegisteredUri);
        var context = CreateContext(registered, registered);
        context.Request = context.Request with { Scope = ["api"] };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.False(context.Request.ClientNamedNoRedirectUri);
    }

    // A request coming back from a page keeps the mark, so the token endpoint still knows no URI was named.
    [Fact]
    public async Task ValidateAsync_RequestComingBack_KeepsTheMarkThatItsClientNamedNone()
    {
        var registered = new Uri(RegisteredUri);
        var context = CreateContext(registered, registered);
        context.Request = context.Request with { Scope = ["api"], ClientNamedNoRedirectUri = true };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.True(context.Request.ClientNamedNoRedirectUri);
    }

    // OAuth 2.1 section 2.3.2: with multiple registered URIs the client "MUST include a redirect URI", and
    // OpenID Connect Core 1.0 section 3.1.2.1 keeps redirect_uri required, a default openid scope included.
    [Theory]
    [InlineData("api", null, 2)]
    [InlineData(Scopes.OpenId, null, 1)]
    [InlineData(null, Scopes.OpenId, 1)]
    public async Task ValidateAsync_RequestWithoutRedirectUri_IsRefusedUnlessOAuthWithOneRegistered(
        string? named, string? defaultScope, int registeredCount)
    {
        Uri[] registered = registeredCount == 1
            ? [new Uri(RegisteredUri)]
            : [new Uri(RegisteredUri), new Uri(RegisteredUri2)];
        var context = CreateContext(null, registered);
        context.Request = context.Request with { Scope = named is null ? [] : [named] };
        context.ClientInfo.DefaultScope = defaultScope is null ? null : [defaultScope];

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
        Assert.Null(context.ValidRedirectUri);
        Assert.Null(context.Request.RedirectUri);
    }

    // FAPI 1.0 Part 1 section 5.2.2 clause 9 and FAPI 2.0 section 5.3.2.2 clause 6 require redirect_uri,
    // so a client held to either names it even with one URI registered.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    public async Task ValidateAsync_FapiClientWithoutRedirectUri_IsRefused(ClientSecurityProfile profile)
    {
        var context = CreateContextFor(ApplicationTypes.Web, null, new Uri(RegisteredUri));
        context.Request = context.Request with { Scope = ["api"] };
        context.ClientInfo.SecurityProfile = profile;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
        Assert.Null(context.ValidRedirectUri);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 2.3: the query "MUST NOT include any parameters defined for
    // use in the authorization response". A host's own client store is checked here too.
    [Theory]
    [InlineData("https://client.example.com/callback?code=1", false)]
    [InlineData("https://client.example.com/callback?iss=x", false)]
    [InlineData("https://client.example.com/callback?tenant=a", true)]
    public async Task ValidateAsync_ARegisteredRedirectUriNamingAResponseParameter_IsRefused(string uri, bool accepted)
    {
        var context = CreateContextFor(ApplicationTypes.Web, new Uri(uri), new Uri(uri));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
    }

    [Fact]
    public async Task ValidateAsync_RequestWithoutRedirectUri_TheRegisteredUriIsHeldToTheSchemesOfItsClientType()
    {
        var context = CreateContextFor(ApplicationTypes.Web, null, new Uri("http://client.example.com/callback"));
        context.Request = context.Request with { Scope = ["api"] };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
        Assert.Null(context.ValidRedirectUri);
    }
}
