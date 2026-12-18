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
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class RedirectUrisValidatorTests
{
    private readonly RedirectUrisValidator _validator;

    public RedirectUrisValidatorTests()
    {
        var type = typeof(RedirectUrisValidator);
        _validator = (RedirectUrisValidator)Activator.CreateInstance(
            type,
            nonPublic: true)!;
    }

    // The deserializer honors neither the non-nullable annotation nor a member initializer against an explicit
    // "redirect_uris": null, so the registrant can leave the property null
    [Fact]
    public async Task ValidateAsync_WithNullRedirectUrisForAuthCode_ShouldReturnError()
    {
        var context = CreateContext(null!, [GrantTypes.AuthorizationCode]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
    }

    private ClientRegistrationValidationContext CreateContext(
        Uri[] redirectUris,
        string[] grantTypes,
        string applicationType = ApplicationTypes.Web)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = redirectUris,
            GrantTypes = grantTypes,
            ApplicationType = applicationType
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithValidHttpsUri_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoRedirectUrisForClientCredentials_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [],
            grantTypes: [GrantTypes.ClientCredentials],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithNoRedirectUrisForAuthCode_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
        Assert.Contains("required", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithNoRedirectUrisForImplicit_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [],
            grantTypes: [GrantTypes.Implicit],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
    }

    // RFC 6749 section 3.1.2: the redirect URI MUST NOT include a fragment component
    [Fact]
    public async Task ValidateAsync_WithFragmentInUri_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://example.com/callback#fragment")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
        Assert.Contains("fragment", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithHttp_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [new Uri("http://example.com/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
        Assert.Contains("secure", result.ErrorDescription);
        Assert.Contains("https", result.ErrorDescription);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2: a native client's loopback URLs "use localhost or
    // the IP loopback literals 127.0.0.1 or [::1] as the hostname"
    [Theory]
    [InlineData("http://localhost/callback", true)]
    [InlineData("http://127.0.0.1:8080/callback", true)]
    [InlineData("http://[::1]/callback", true)]
    [InlineData("http://127.0.0.2/callback", false)]
    [InlineData("http://127.255.255.254/callback", false)]
    [InlineData("http://[::ffff:127.0.0.1]/callback", false)]
    public async Task ValidateAsync_NativeClientHttpHost_AcceptsOnlyNamedLoopbackHosts(string uri, bool accepted)
    {
        var context = CreateContext(
            redirectUris: [new Uri(uri)],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
        if (!accepted)
        {
            Assert.Equal(ErrorCodes.InvalidRedirectUri, result!.Error);
            Assert.Contains("localhost", result.ErrorDescription);
            Assert.Contains("127.0.0.1", result.ErrorDescription);
            Assert.Contains("[::1]", result.ErrorDescription);
        }
    }

    // A trailing dot, full-width letters or an ideographic full stop name the same loopback host once normalized
    [Theory]
    [InlineData("https://127.0.0.2/callback")]
    [InlineData("https://localhost./callback")]
    [InlineData("https://LOCALHOST./callback")]
    [InlineData("https://127.0.0.1./callback")]
    [InlineData("https://ｌｏｃａｌｈｏｓｔ/callback")]
    [InlineData("https://localhost。/callback")]
    [InlineData("https://１２７.０.０.１/callback")]
    [InlineData("https://127.0.0.2./callback")]
    [InlineData("https://[::ffff:127.0.0.2]/callback")]
    public async Task ValidateAsync_WebClientWithLoopbackHost_ShouldReturnError(string uri)
        => await AssertWebClientRedirectUri(uri, accepted: false);

    [Theory]
    [InlineData("https://example.com./callback")]
    [InlineData("https://foo.localhost./callback")]
    [InlineData("https://127.0.0.1.example.com/callback")]
    [InlineData("https://[::ffff:8.8.8.8]/callback")]
    public async Task ValidateAsync_WebClientWithNameResemblingLoopback_ShouldReturnNull(string uri)
        => await AssertWebClientRedirectUri(uri, accepted: true);

    private async Task AssertWebClientRedirectUri(string uri, bool accepted)
    {
        var context = CreateContext(
            redirectUris: [new Uri(uri)],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(accepted, result == null);
        if (!accepted)
            Assert.Equal(ErrorCodes.InvalidRedirectUri, result!.Error);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithLocalhost_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://localhost/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
        Assert.Contains("localhost", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WebClientWithLoopbackIp_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://127.0.0.1/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttpLocalhost_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("http://localhost/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttpLoopback_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("http://127.0.0.1:8080/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttpNonLocalhost_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [new Uri("http://example.com/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
        Assert.Contains("127.0.0.1", result.ErrorDescription);
        Assert.Contains("[::1]", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithHttps_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
        Assert.Contains("custom URI schemes", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithCustomScheme_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("com.example.app:/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleValidUris_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris:
            [
                new Uri("https://example.com/callback1"),
                new Uri("https://example.com/callback2"),
                new Uri("https://app.example.com/callback")
            ],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithOneInvalidUri_ShouldReturnErrorForFirstInvalid()
    {
        var context = CreateContext(
            redirectUris:
            [
                new Uri("https://example.com/callback1"),
                new Uri("https://example.com/callback#fragment"),
                new Uri("https://example.com/callback3")
            ],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Contains("fragment", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithQueryParameters_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://example.com/callback?param=value")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPath_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://example.com/app/callback/oauth")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomPort_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("https://example.com:8443/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_NativeClientWithIPv6Loopback_ShouldReturnNull()
    {
        var context = CreateContext(
            redirectUris: [new Uri("http://[::1]:8080/callback")],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithRefreshTokenGrant_ShouldRequireRedirectUri()
    {
        var context = CreateContext(
            redirectUris: [TestConstants.DefaultRedirectUri],
            grantTypes: [GrantTypes.RefreshToken],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithRefreshTokenGrantNoRedirectUri_ShouldReturnError()
    {
        var context = CreateContext(
            redirectUris: [],
            grantTypes: [GrantTypes.RefreshToken],
            applicationType: ApplicationTypes.Web);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
    }

    // RFC 8252 section 8.4: "any private-use URI scheme that doesn't contain a period character (".") SHOULD be
    // rejected". javascript, data and vbscript carry none, and a response posted to one would run in this origin
    [Theory]
    [InlineData("myapp:/callback")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/html,callback")]
    [InlineData("vbscript:msgbox(1)")]
    public async Task ValidateAsync_NativeClientWithSchemeWithoutPeriod_ShouldReturnError(string uri)
    {
        var context = CreateContext(
            redirectUris: [new Uri(uri)],
            grantTypes: [GrantTypes.AuthorizationCode],
            applicationType: ApplicationTypes.Native);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
    }

    // A web client is held to https, so a script scheme never reaches it either
    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("com.example.app:/callback")]
    public async Task ValidateAsync_WebClientWithNonHttpsScheme_ShouldReturnError(string uri)
    {
        var context = CreateContext(
            redirectUris: [new Uri(uri)],
            grantTypes: [GrantTypes.AuthorizationCode]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, result.Error);
    }
}
