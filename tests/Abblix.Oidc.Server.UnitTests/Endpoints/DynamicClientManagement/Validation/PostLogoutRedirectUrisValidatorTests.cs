// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class PostLogoutRedirectUrisValidatorTests
{
    private readonly PostLogoutRedirectUrisValidator _validator = new();

    private ClientRegistrationValidationContext CreateContext(
        Uri[] postLogoutRedirectUris,
        string applicationType = ApplicationTypes.Web)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            PostLogoutRedirectUris = postLogoutRedirectUris,
            ApplicationType = applicationType
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoPostLogoutUris_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithValidHttpsUri_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com/logout-callback")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithFragmentInUri_ShouldReturnError()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com/logout#fragment")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("fragment", result.ErrorDescription);
        Assert.Contains("post_logout_redirect_uris", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithHttp_ShouldReturnError()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("http://example.com/logout")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("secure", result.ErrorDescription);
        Assert.Contains("https", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithLocalhost_ShouldReturnError()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://localhost/logout")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("localhost", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithLoopbackIp_ShouldReturnError()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://127.0.0.1/logout")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttpLocalhost_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("http://localhost/logout")],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttpLoopback_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("http://127.0.0.1:8080/logout")],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2 names localhost, 127.0.0.1 and [::1] as the loopback
    // hosts of a native client's http URIs, applied here to post-logout ones too
    [Theory]
    [InlineData("http://localhost/logout", true)]
    [InlineData("http://127.0.0.1:8080/logout", true)]
    [InlineData("http://[::1]/logout", true)]
    [InlineData("http://127.0.0.2/logout", false)]
    [InlineData("http://127.255.255.254/logout", false)]
    [InlineData("http://[::ffff:127.0.0.1]/logout", false)]
    public async Task ValidateAsync_NativeClientHttpHost_AcceptsOnlyNamedLoopbackHosts(string uri, bool accepted)
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri(uri)],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
        if (!accepted)
        {
            Assert.Equal(ErrorCodes.InvalidClientMetadata, result!.Error);
            Assert.Contains("localhost", result.ErrorDescription);
            Assert.Contains("127.0.0.1", result.ErrorDescription);
            Assert.Contains("[::1]", result.ErrorDescription);
        }
    }

    // A trailing dot, full-width letters or an ideographic full stop name the same loopback host once normalized
    [Theory]
    [InlineData("https://127.0.0.2/logout")]
    [InlineData("https://localhost./logout")]
    [InlineData("https://LOCALHOST./logout")]
    [InlineData("https://127.0.0.1./logout")]
    [InlineData("https://ｌｏｃａｌｈｏｓｔ/logout")]
    [InlineData("https://localhost。/logout")]
    [InlineData("https://１２７.０.０.１/logout")]
    [InlineData("https://127.0.0.2./logout")]
    [InlineData("https://[::ffff:127.0.0.2]/logout")]
    public async Task ValidateAsync_WebClientWithLoopbackHost_ShouldReturnError(string uri)
        => await AssertWebClientPostLogoutUri(uri, accepted: false);

    [Theory]
    [InlineData("https://example.com./logout")]
    [InlineData("https://foo.localhost./logout")]
    [InlineData("https://127.0.0.1.example.com/logout")]
    [InlineData("https://[::ffff:8.8.8.8]/logout")]
    public async Task ValidateAsync_WebClientWithNameResemblingLoopback_ShouldReturnNull(string uri)
        => await AssertWebClientPostLogoutUri(uri, accepted: true);

    private async Task AssertWebClientPostLogoutUri(string uri, bool accepted)
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri(uri)],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
        if (!accepted)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, result!.Error);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttpNonLocalhost_ShouldReturnError()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("http://example.com/logout")],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("localhost", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttps_ShouldReturnError()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com/logout")],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("custom URI schemes", result.ErrorDescription);
    }

    // The type comes from the request body, and a client with no redirect URI never meets the redirect URI
    // validator's refusal, so an unknown one is refused here
    [Fact]
    public async Task ValidateAsync_UnknownApplicationType_IsInvalidClientMetadata()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com/logout")],
            applicationType: "service");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, Assert.IsType<OidcError>(result).Error);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithCustomScheme_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("com.example.app:/logout")],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleValidUris_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris:
            [
                new Uri("https://example.com/logout1"),
                new Uri("https://example.com/logout2"),
                new Uri("https://app.example.com/logout")
            ],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithOneInvalidUri_ShouldReturnErrorForFirstInvalid()
    {
        var context = CreateContext(
            postLogoutRedirectUris:
            [
                new Uri("https://example.com/logout1"),
                new Uri("https://example.com/logout#fragment"),
                new Uri("https://example.com/logout3")
            ],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("fragment", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithQueryParameters_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com/logout?state=value")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPath_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com/app/logout/complete")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomPort_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("https://example.com:8443/logout")],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithIPv6Loopback_ShouldReturnNull()
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri("http://[::1]:8080/logout")],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 8252 section 8.4 has a private-use scheme without a period rejected, and javascript, data and vbscript
    // carry none, so the redirect URI rule holds for post-logout URIs too
    [Theory]
    [InlineData("myapp:/logout")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/html,logout")]
    [InlineData("vbscript:msgbox(1)")]
    public async Task ValidateAsync_NativeClientWithSchemeWithoutPeriod_ShouldReturnError(string uri)
    {
        var context = CreateContext(
            postLogoutRedirectUris: [new Uri(uri)],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }
}
