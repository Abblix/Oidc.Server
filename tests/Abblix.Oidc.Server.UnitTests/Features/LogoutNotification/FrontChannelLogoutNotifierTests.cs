// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.LogoutNotification;

// OpenID Connect Front-Channel Logout 1.0 section 2: a client that requires a session gets iss and sid.
public class FrontChannelLogoutNotifierTests
{
    private readonly FrontChannelLogoutNotifier _notifier;

    public FrontChannelLogoutNotifierTests()
    {
        _notifier = new FrontChannelLogoutNotifier();
    }

    private static ClientInfo CreateClientInfo(FrontChannelLogoutOptions? frontChannelLogout)
    {
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId)
        {
            FrontChannelLogout = frontChannelLogout
        };
        return clientInfo;
    }

    private static ClientInfo CreateClientInfoWithFrontChannelLogout(bool requiresSessionId = true)
    {
        return CreateClientInfo(new FrontChannelLogoutOptions(
            new Uri("https://client.example.com/frontchannel_logout"),
            RequiresSessionId: requiresSessionId));
    }

    private static LogoutContext CreateLogoutContext(
        string? sessionId = "session_123",
        string? subjectId = "user_123",
        string? issuer = "https://server.example.com")
    {
        return new LogoutContext(
            sessionId!,
            subjectId!,
            issuer!);
    }

    [Fact]
    public void FrontChannelLogoutSupported_ShouldBeTrue()
    {
        Assert.True(_notifier.FrontChannelLogoutSupported);
    }

    [Fact]
    public void FrontChannelLogoutSessionSupported_ShouldBeTrue()
    {
        Assert.True(_notifier.FrontChannelLogoutSessionSupported);
    }

    [Fact]
    public void BackChannelLogoutSupported_ShouldBeFalse()
    {
        Assert.False(_notifier.BackChannelLogoutSupported);
    }

    [Fact]
    public void BackChannelLogoutSessionSupported_ShouldBeFalse()
    {
        Assert.False(_notifier.BackChannelLogoutSessionSupported);
    }

    [Fact]
    public async Task NotifyClientAsync_WithFrontChannelLogout_ShouldAddUriToContext()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout();
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Single(logoutContext.FrontChannelLogoutRequestUris);
        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("iss=", uri.Query);
        Assert.Contains("sid=", uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithoutFrontChannelLogout_ShouldNotAddUri()
    {
        var clientInfo = CreateClientInfo(frontChannelLogout: null);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Empty(logoutContext.FrontChannelLogoutRequestUris);
    }

    [Fact]
    public async Task NotifyClientAsync_WithRequiresSessionId_ShouldIncludeIssuerInUri()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(issuer: "https://my-issuer.example.com");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("iss=https", uri.Query);
        Assert.Contains("my-issuer.example.com", uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithRequiresSessionId_ShouldIncludeSessionIdInUri()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(sessionId: "my_session_abc123");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("sid=my_session_abc123", uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithoutRequiresSessionId_ShouldNotAddQueryParameters()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: false);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Empty(uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithRequiresSessionIdButNullSessionId_ShouldThrowException()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(sessionId: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));

        Assert.Contains("requires session id", exception.Message);
        Assert.Contains(TestConstants.DefaultClientId, exception.Message);
    }

    [Fact]
    public async Task NotifyClientAsync_WithRequiresSessionIdButEmptySessionId_ShouldThrowException()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(sessionId: string.Empty);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));

        Assert.Contains("requires session id", exception.Message);
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldPreserveBaseUri()
    {
        var baseUri = new Uri("https://client.example.com/custom/logout/path");
        var frontChannelLogout = new FrontChannelLogoutOptions(baseUri, RequiresSessionId: true);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Equal("https", uri.Scheme);
        Assert.Equal("client.example.com", uri.Host);
        Assert.Contains("/custom/logout/path", uri.AbsolutePath);
    }

    [Fact]
    public async Task NotifyClientAsync_MultipleSequentialCalls_ShouldAddMultipleUris()
    {
        var clientInfo1 = new ClientInfo("client_1")
        {
            FrontChannelLogout = new FrontChannelLogoutOptions(
                new Uri("https://client1.example.com/logout"),
                RequiresSessionId: false)
        };
        var clientInfo2 = new ClientInfo("client_2")
        {
            FrontChannelLogout = new FrontChannelLogoutOptions(
                new Uri("https://client2.example.com/logout"),
                RequiresSessionId: false)
        };
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo1, logoutContext);
        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo2, logoutContext);

        Assert.Equal(2, logoutContext.FrontChannelLogoutRequestUris.Count);
        Assert.Contains(logoutContext.FrontChannelLogoutRequestUris, u => u.Host == "client1.example.com");
        Assert.Contains(logoutContext.FrontChannelLogoutRequestUris, u => u.Host == "client2.example.com");
    }

    [Fact]
    public async Task NotifyClientAsync_MixedClients_ShouldOnlyAddConfiguredOnes()
    {
        var clientWithLogout = CreateClientInfoWithFrontChannelLogout(requiresSessionId: false);
        var clientWithoutLogout = CreateClientInfo(frontChannelLogout: null);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientWithLogout, logoutContext);
        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientWithoutLogout, logoutContext);

        Assert.Single(logoutContext.FrontChannelLogoutRequestUris);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentIssuers_ShouldEncodeCorrectly()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(issuer: "https://issuer.example.com:8443/auth");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("iss=", uri.Query);
        Assert.Contains("8443", uri.Query);
        Assert.Contains("auth", uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithSpecialCharactersInSessionId_ShouldEncodeCorrectly()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(sessionId: "session-123_456.789~abc");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        var query = uri.Query;
        Assert.Contains("sid=", query);
        // The session ID should be present in some form (may be URL-encoded)
        Assert.True(query.Contains("123") || query.Contains("%"));
    }

    [Fact]
    public async Task NotifyClientAsync_WithVeryLongSessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var longSessionId = new string('a', 500);
        var logoutContext = CreateLogoutContext(sessionId: longSessionId);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("sid=", uri.Query);
        Assert.NotEmpty(uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithWhitespaceInSessionId_ShouldEncodeCorrectly()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(sessionId: "session with spaces");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        var query = uri.Query;
        Assert.Contains("sid=", query);
        Assert.True(query.Contains("%20") || query.Contains("+"));
    }

    [Fact]
    public async Task NotifyClientAsync_WithExistingQueryParameters_ShouldAppendParameters()
    {
        var baseUri = new Uri("https://client.example.com/logout?existing=param");
        var frontChannelLogout = new FrontChannelLogoutOptions(baseUri, RequiresSessionId: true);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        var query = uri.Query;
        Assert.Contains("existing=param", query);
        Assert.Contains("iss=", query);
        Assert.Contains("sid=", query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithFragment_ShouldPreserveFragment()
    {
        var baseUri = new Uri("https://client.example.com/logout#section");
        var frontChannelLogout = new FrontChannelLogoutOptions(baseUri, RequiresSessionId: false);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Equal("#section", uri.Fragment);
    }

    [Fact]
    public async Task NotifyClientAsync_WithHttpsUri_ShouldWork()
    {
        var httpsUri = new Uri("https://secure.client.com/logout");
        var frontChannelLogout = new FrontChannelLogoutOptions(httpsUri, RequiresSessionId: false);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Equal("https", uri.Scheme);
    }

    // The notifier does not require HTTPS, so a local HTTP endpoint stays usable.
    [Fact]
    public async Task NotifyClientAsync_WithHttpUri_ShouldWork()
    {
        var httpUri = new Uri("http://localhost:5000/logout");
        var frontChannelLogout = new FrontChannelLogoutOptions(httpUri, RequiresSessionId: false);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Equal("http", uri.Scheme);
        Assert.Equal("localhost", uri.Host);
    }

    [Fact]
    public async Task NotifyClientAsync_WithPortNumber_ShouldPreservePort()
    {
        var uriWithPort = new Uri("https://client.example.com:8443/logout");
        var frontChannelLogout = new FrontChannelLogoutOptions(uriWithPort, RequiresSessionId: false);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Equal(8443, uri.Port);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentClientIds_ExceptionShouldIncludeClientId()
    {
        var clientInfo = new ClientInfo("specific_client_abc123")
        {
            FrontChannelLogout = new FrontChannelLogoutOptions(
                new Uri("https://client.example.com/logout"),
                RequiresSessionId: true)
        };
        var logoutContext = CreateLogoutContext(sessionId: null);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));

        Assert.Contains("specific_client_abc123", exception.Message);
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldCompleteImmediately()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: false);
        var logoutContext = CreateLogoutContext();

        var task = _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.True(task.IsCompleted);
        await task;
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentSubjectIds_ShouldNotAffectUri()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext1 = CreateLogoutContext(sessionId: "session_123", subjectId: "user_1");
        var logoutContext2 = CreateLogoutContext(sessionId: "session_123", subjectId: "user_2");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext1);
        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext2);

        var uri1 = logoutContext1.FrontChannelLogoutRequestUris[0];
        var uri2 = logoutContext2.FrontChannelLogoutRequestUris[0];
        Assert.Equal(uri1.Query, uri2.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithSpecialCharactersInPath_ShouldWork()
    {
        var uriWithSpecialPath = new Uri("https://client.example.com/logout-endpoint_v2");
        var frontChannelLogout = new FrontChannelLogoutOptions(uriWithSpecialPath, RequiresSessionId: false);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("logout-endpoint_v2", uri.AbsolutePath);
    }

    [Fact]
    public async Task NotifyClientAsync_WithSubdomain_ShouldPreserveSubdomain()
    {
        var uriWithSubdomain = new Uri("https://auth.client.example.com/logout");
        var frontChannelLogout = new FrontChannelLogoutOptions(uriWithSubdomain, RequiresSessionId: false);
        var clientInfo = CreateClientInfo(frontChannelLogout);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Equal("auth.client.example.com", uri.Host);
    }

    [Fact]
    public async Task NotifyClientAsync_WithSpecialCharactersInIssuer_ShouldEncodeCorrectly()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(issuer: "https://issuer.example.com/auth/realm-1");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        var query = uri.Query;
        Assert.Contains("iss=", query);
        Assert.Contains("realm", query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithNumericSessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var logoutContext = CreateLogoutContext(sessionId: "1234567890");

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains("sid=1234567890", uri.Query);
    }

    [Fact]
    public async Task NotifyClientAsync_WithUuidSessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithFrontChannelLogout(requiresSessionId: true);
        var uuidSessionId = "550e8400-e29b-41d4-a716-446655440000";
        var logoutContext = CreateLogoutContext(sessionId: uuidSessionId);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var uri = logoutContext.FrontChannelLogoutRequestUris[0];
        Assert.Contains($"sid={uuidSessionId}", uri.Query);
    }
}
