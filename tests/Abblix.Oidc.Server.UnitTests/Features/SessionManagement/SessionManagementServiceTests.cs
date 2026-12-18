// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using static System.Web.HttpUtility;
using System.Buffers.Text;

namespace Abblix.Oidc.Server.UnitTests.Features.SessionManagement;

public class SessionManagementServiceTests
{
    private const string CookieName = "TestSessionCookie";
    private const string CookieDomain = "example.com";
    private const string ClientId = TestConstants.DefaultClientId;
    private const string SessionId = "session_abc456";
    private const string PathBase = "/auth";
    private const string RedirectUriString = "https://client.example.com/callback";

    private readonly Mock<IOptionsSnapshot<OidcOptions>> _optionsSnapshot;
    private readonly Mock<IRequestInfoProvider> _requestInfoProvider;
    private readonly OidcOptions _oidcOptions;

    public SessionManagementServiceTests()
    {
        _oidcOptions = new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.CheckSession,
            CheckSessionCookie = new CheckSessionCookieOptions
            {
                Name = CookieName,
                Domain = CookieDomain,
            }
        };

        _optionsSnapshot = new Mock<IOptionsSnapshot<OidcOptions>>(MockBehavior.Strict);
        _optionsSnapshot.Setup(o => o.Value).Returns(_oidcOptions);

        _requestInfoProvider = new Mock<IRequestInfoProvider>(MockBehavior.Strict);
    }

    private SessionManagementService Service(IOptionsSnapshot<OidcOptions> options)
        => new(options, _requestInfoProvider.Object);

    private static TenantDefinition ServedAt(string tenantId)
        => new() { Id = tenantId, Issuer = new Uri("https://auth.example.com/tenants/acme") };

    // Tenants sharing a host share its cookies, so each tenant's check-session cookie carries its own id
    [Fact]
    public void GetSessionCookie_CarriesTheTenantsId()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(string.Empty);

        var cookie = Service(_optionsSnapshot.Object).GetSessionCookie(ServedAt("acme-eu_1"), SessionPersistence.BrowserSession);

        Assert.Equal($"{_oidcOptions.CheckSessionCookie.Name}.acme-eu_1", cookie.Name);
    }

    // A host's own catalog passes none of the server's checks, so an id that could spell another tenant's cookie, or
    // holds what a cookie name cannot, gets no cookie at all
    [Theory]
    [InlineData("acme.eu")]
    [InlineData("acme;eu")]
    [InlineData("acme eu")]
    public void GetSessionCookie_OfATenantThatCannotNameIt_IsRefused(string tenantId)
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(string.Empty);
        var service = Service(_optionsSnapshot.Object);

        Assert.Throws<InvalidOperationException>(() => service.GetSessionCookie(ServedAt(tenantId), SessionPersistence.BrowserSession));
    }

    [Fact]
    public void Enabled_WhenCheckSessionEndpointEnabled_ReturnsTrue()
    {
        _oidcOptions.EnabledEndpoints = OidcEndpoints.CheckSession;
        var service = Service(_optionsSnapshot.Object);

        var result = service.Enabled;

        Assert.True(result);
    }

    [Fact]
    public void Enabled_WhenCheckSessionEndpointNotEnabled_ReturnsFalse()
    {
        _oidcOptions.EnabledEndpoints = OidcEndpoints.Token | OidcEndpoints.Authorize;
        var service = Service(_optionsSnapshot.Object);

        var result = service.Enabled;

        Assert.False(result);
    }

    [Fact]
    public void Enabled_WhenMultipleEndpointsIncludingCheckSession_ReturnsTrue()
    {
        _oidcOptions.EnabledEndpoints = OidcEndpoints.Authorize | OidcEndpoints.Token | OidcEndpoints.CheckSession | OidcEndpoints.UserInfo;
        var service = Service(_optionsSnapshot.Object);

        var result = service.Enabled;

        Assert.True(result);
    }

    [Fact]
    public void Enabled_WhenNoEndpointsEnabled_ReturnsFalse()
    {
        _oidcOptions.EnabledEndpoints = 0;
        var service = Service(_optionsSnapshot.Object);

        var result = service.Enabled;

        Assert.False(result);
    }

    [Fact]
    public void GetSessionCookie_ReturnsCookieWithCorrectName()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.Equal($"{CookieName}.{TestIssuer.TenantId}", cookie.Name);
    }

    // The check-session page compares this cookie, so a persistent session's cookie must survive a browser restart too
    [Fact]
    public void GetSessionCookie_LastsAsLongAsTheSession()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds(1_900_000_000);

        Assert.Equal(expiresAt, service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.Until(expiresAt)).Options.Expires);
        Assert.Null(service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession).Options.Expires);
    }

    // The check-session page's script reads the cookie, so it cannot be HttpOnly
    [Fact]
    public void GetSessionCookie_SetsHttpOnlyToFalse()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.False(cookie.Options.HttpOnly);
    }

    // An essential cookie is not withheld by a cookie-consent policy
    [Fact]
    public void GetSessionCookie_SetsIsEssentialToTrue()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.True(cookie.Options.IsEssential);
    }

    [Fact]
    public void GetSessionCookie_WhenHttps_SetsSecureToTrue()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.True(cookie.Options.Secure);
        _requestInfoProvider.Verify(r => r.IsHttps, Times.Once);
    }

    [Fact]
    public void GetSessionCookie_WhenHttp_SetsSecureToFalse()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(false);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.False(cookie.Options.Secure);
        _requestInfoProvider.Verify(r => r.IsHttps, Times.Once);
    }

    [Fact]
    public void GetSessionCookie_SetsPathFromRequestInfoProvider()
    {
        var options = new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.CheckSession,
            CheckSessionCookie = new CheckSessionCookieOptions
            {
                Name = CookieName,
                Domain = CookieDomain,
                // Empty path should fall back to RequestInfoProvider.PathBase
                Path = "",
            }
        };
        var optionsSnapshot = new Mock<IOptionsSnapshot<OidcOptions>>(MockBehavior.Strict);
        optionsSnapshot.Setup(o => o.Value).Returns(options);

        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.Equal(PathBase, cookie.Options.Path);
        _requestInfoProvider.Verify(r => r.PathBase, Times.Once);
    }

    [Fact]
    public void GetSessionCookie_SetsDomainFromOptions()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.Equal(CookieDomain, cookie.Options.Domain);
    }

    // The check-session iframe is embedded cross-site, where only a SameSite=None cookie reaches its script
    [Fact]
    public void GetSessionCookie_SetsSameSiteToNone()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.Equal("None", cookie.Options.SameSite);
    }

    [Fact]
    public void GetSessionCookie_ReturnsNewInstanceEachTime()
    {
        _requestInfoProvider.Setup(r => r.IsHttps).Returns(true);
        _requestInfoProvider.Setup(r => r.PathBase).Returns(PathBase);
        var service = Service(_optionsSnapshot.Object);

        var cookie1 = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);
        var cookie2 = service.GetSessionCookie(SingleIssuer.Tenant, SessionPersistence.BrowserSession);

        Assert.NotSame(cookie1, cookie2);
        Assert.NotSame(cookie1.Options, cookie2.Options);
    }

    [Fact]
    public void GetSessionState_GeneratesCorrectFormat()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var sessionState = service.GetSessionState(request, SessionId);

        Assert.Contains(".", sessionState);
        var parts = sessionState.Split('.');
        Assert.Equal(2, parts.Length);
        // The hash, then the salt.
        Assert.NotEmpty(parts[0]);
        Assert.NotEmpty(parts[1]);
    }

    [Fact]
    public void GetSessionState_UsesClientIdFromRequest()
    {
        var request1 = CreateRequest(clientId: "client_1");
        var request2 = CreateRequest(clientId: "client_2");
        var service = Service(_optionsSnapshot.Object);

        var state1 = service.GetSessionState(request1, SessionId);
        var state2 = service.GetSessionState(request2, SessionId);

        Assert.NotEqual(state1.Split('.')[0], state2.Split('.')[0]);
    }

    [Fact]
    public void GetSessionState_UsesOriginFromRedirectUri()
    {
        var request1 = CreateRequest(redirectUri: new Uri("https://client1.example.com/callback"));
        var request2 = CreateRequest(redirectUri: new Uri("https://client2.example.com/callback"));
        var service = Service(_optionsSnapshot.Object);

        var state1 = service.GetSessionState(request1, SessionId);
        var state2 = service.GetSessionState(request2, SessionId);

        Assert.NotEqual(state1.Split('.')[0], state2.Split('.')[0]);
    }

    [Fact]
    public void GetSessionState_UsesProvidedSessionId()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var state1 = service.GetSessionState(request, "session_1");
        var state2 = service.GetSessionState(request, "session_2");

        Assert.NotEqual(state1.Split('.')[0], state2.Split('.')[0]);
    }

    [Fact]
    public void GetSessionState_GeneratesRandomSalt()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var sessionState = service.GetSessionState(request, SessionId);
        var salt = sessionState.Split('.')[1];

        // 16 bytes = 32 hex characters
        Assert.Equal(32, salt.Length);
        Assert.All(salt, c => Assert.True(Uri.IsHexDigit(c)));
    }

    [Fact]
    public void GetSessionState_GeneratesDifferentSalts()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var state1 = service.GetSessionState(request, SessionId);
        var state2 = service.GetSessionState(request, SessionId);

        var salt1 = state1.Split('.')[1];
        var salt2 = state2.Split('.')[1];
        Assert.NotEqual(salt1, salt2);
    }

    [Fact]
    public void GetSessionState_DifferentSaltsProduceDifferentHashes()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var state1 = service.GetSessionState(request, SessionId);
        var state2 = service.GetSessionState(request, SessionId);

        var hash1 = state1.Split('.')[0];
        var hash2 = state2.Split('.')[0];
        Assert.NotEqual(hash1, hash2);
    }

    [Fact]
    public void GetSessionState_UsesSha256Hash()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var sessionState = service.GetSessionState(request, SessionId);
        var parts = sessionState.Split('.');
        var hash = parts[0];
        var salt = parts[1];

        var origin = request.RedirectUri!.GetOrigin();
        var input = string.Join(" ", request.ClientId, origin, SessionId, salt);
        var expectedHash = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));

        Assert.Equal(expectedHash, hash);
    }

    [Fact]
    public void GetSessionState_HashIsUrlSafeEncoded()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var sessionState = service.GetSessionState(request, SessionId);
        var hash = sessionState.Split('.')[0];

        Assert.DoesNotContain("+", hash);
        Assert.DoesNotContain("/", hash);
        Assert.DoesNotContain("=", hash);
    }

    [Fact]
    public void GetSessionState_SaltIsHexString()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var sessionState = service.GetSessionState(request, SessionId);
        var salt = sessionState.Split('.')[1];

        Assert.All(salt, c => Assert.True(Uri.IsHexDigit(c)));
    }

    [Fact]
    public void GetSessionState_FormatHasDotSeparator()
    {
        var request = CreateRequest();
        var service = Service(_optionsSnapshot.Object);

        var sessionState = service.GetSessionState(request, SessionId);

        Assert.Matches(@"^[A-Za-z0-9_-]+\.[a-fA-F0-9]{32}$", sessionState);
    }

    [Fact]
    public void GetSessionState_WhenRedirectUriIsNull_Throws()
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            RedirectUri = null
        };
        var service = Service(_optionsSnapshot.Object);

        Assert.Throws<InvalidOperationException>(() => service.GetSessionState(request, SessionId));
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_ReturnsCheckSessionResponse()
    {
        var service = Service(_optionsSnapshot.Object);

        var response = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.NotNull(response);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_ReturnsHtmlContent()
    {
        var service = Service(_optionsSnapshot.Object);

        var response = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.NotNull(response.HtmlContent);
        Assert.NotEmpty(response.HtmlContent);
        Assert.Contains("<!DOCTYPE", response.HtmlContent, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_ContainsCheckSessionJavaScript()
    {
        var service = Service(_optionsSnapshot.Object);

        var response = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.Contains("<script", response.HtmlContent, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_ReplacesCookieNamePlaceholder()
    {
        var service = Service(_optionsSnapshot.Object);

        var response = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.DoesNotContain("{{cookieName}}", response.HtmlContent);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_EscapesCookieNameForJavaScript()
    {
        var options = new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.CheckSession,
            CheckSessionCookie = new CheckSessionCookieOptions
            {
                Name = "Test\"Cookie'Name"
            }
        };
        var optionsSnapshot = new Mock<IOptionsSnapshot<OidcOptions>>(MockBehavior.Strict);
        optionsSnapshot.Setup(o => o.Value).Returns(options);
        var service = Service(optionsSnapshot.Object);

        var response = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.Contains(JavaScriptStringEncode($"Test\"Cookie'Name.{TestIssuer.TenantId}", true), response.HtmlContent);
        Assert.DoesNotContain("Test\"Cookie'Name", response.HtmlContent);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_IncludesCorrectCookieName()
    {
        var service = Service(_optionsSnapshot.Object);

        var response = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.Equal($"{CookieName}.{TestIssuer.TenantId}", response.CacheKey);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_ReadsEmbeddedResourceEachCall()
    {
        var service = Service(_optionsSnapshot.Object);

        var response1 = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);
        var response2 = await service.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.NotSame(response1, response2);
        Assert.Equal(response1.HtmlContent, response2.HtmlContent);
    }

    [Fact]
    public async Task GetCheckSessionResponseAsync_DifferentCookieNamesProduceDifferentHtml()
    {
        var options1 = new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.CheckSession,
            CheckSessionCookie = new CheckSessionCookieOptions
            {
                Name = "CookieName1"
            }
        };
        var optionsSnapshot1 = new Mock<IOptionsSnapshot<OidcOptions>>(MockBehavior.Strict);
        optionsSnapshot1.Setup(o => o.Value).Returns(options1);
        var service1 = Service(optionsSnapshot1.Object);
        var response1 = await service1.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        var options2 = new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.CheckSession,
            CheckSessionCookie = new CheckSessionCookieOptions
            {
                Name = "CookieName2"
            }
        };
        var optionsSnapshot2 = new Mock<IOptionsSnapshot<OidcOptions>>(MockBehavior.Strict);
        optionsSnapshot2.Setup(o => o.Value).Returns(options2);
        var service2 = Service(optionsSnapshot2.Object);
        var response2 = await service2.GetCheckSessionResponseAsync(SingleIssuer.Tenant);

        Assert.NotEqual(response1.HtmlContent, response2.HtmlContent);
        Assert.Contains(JavaScriptStringEncode($"CookieName1.{TestIssuer.TenantId}", true), response1.HtmlContent);
        Assert.Contains(JavaScriptStringEncode($"CookieName2.{TestIssuer.TenantId}", true), response2.HtmlContent);
    }

    private static AuthorizationRequest CreateRequest(
        string? clientId = null,
        Uri? redirectUri = null)
    {
        return new AuthorizationRequest
        {
            ClientId = clientId ?? ClientId,
            RedirectUri = redirectUri ?? new Uri(RedirectUriString),
        };
    }
}
