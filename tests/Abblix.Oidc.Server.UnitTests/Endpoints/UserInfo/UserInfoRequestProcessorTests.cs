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
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.UserInfo;
using Abblix.Oidc.Server.Endpoints.UserInfo.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.UserInfo;

public class UserInfoRequestProcessorTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;

    private readonly Mock<IUserClaimsProvider> _userClaimsProvider;
    private readonly UserInfoRequestProcessor _processor;

    public UserInfoRequestProcessorTests()
    {
        _userClaimsProvider = new Mock<IUserClaimsProvider>(MockBehavior.Strict);
        _processor = new UserInfoRequestProcessor(
            SingleIssuer.LicensedCatalog,
            _userClaimsProvider.Object);
    }

    private static UserInfoRequest CreateUserInfoRequest() => new()
    {
        AccessTokenInForm = "access_token_value",
    };

    private static ValidUserInfoRequest CreateValidUserInfoRequest()
    {
        var request = CreateUserInfoRequest();

        var authSession = new Abblix.Oidc.Server.Features.UserAuthentication.AuthSession(
            "user_123",
            "session_123",
            TimeProvider.System.GetUtcNow(),
            "local");

        var authContext = new Abblix.Oidc.Server.Common.AuthorizationContext(
            TestConstants.DefaultClientId,
            [TestConstants.DefaultScope, Scopes.Profile, Scopes.Email],
            null);

        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        return new ValidUserInfoRequest(request, authSession, authContext, clientInfo);
    }

    private static JsonObject CreateUserClaims()
    {
        return new JsonObject
        {
            ["sub"] = "user_123",
            ["name"] = "John Doe",
            ["email"] = "john@example.com",
            ["email_verified"] = true
        };
    }

    [Fact]
    public async Task ProcessAsync_WithUserClaimsFound_ShouldReturnSuccess()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();
        var issuer = Issuer;

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                validRequest.AuthSession,
                validRequest.AuthContext.Scope,
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                validRequest.ClientInfo))
            .ReturnsAsync(userClaims);


        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.NotNull(response);
        Assert.Same(userClaims, response.User);
        Assert.Same(validRequest.ClientInfo, response.ClientInfo);
        Assert.Equal(issuer, response.Issuer);
    }

    [Fact]
    public async Task ProcessAsync_WithNullUserClaims_ShouldReturnError()
    {
        var validRequest = CreateValidUserInfoRequest();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .ReturnsAsync((JsonObject?)null);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
        Assert.Contains("user claims", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ProcessAsync_ShouldCallUserClaimsProviderWithCorrectParameters()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                validRequest.AuthSession,
                validRequest.AuthContext.Scope,
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                validRequest.ClientInfo))
            .ReturnsAsync(userClaims);


        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        _userClaimsProvider.Verify(
            p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                validRequest.AuthSession,
                validRequest.AuthContext.Scope,
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                validRequest.ClientInfo),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnUserClaimsInResponse()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .ReturnsAsync(userClaims);


        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal("user_123", response.User["sub"]?.GetValue<string>());
        Assert.Equal("John Doe", response.User["name"]?.GetValue<string>());
        Assert.Equal("john@example.com", response.User["email"]?.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnClientInfoInResponse()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .ReturnsAsync(userClaims);


        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Same(validRequest.ClientInfo, response.ClientInfo);
        Assert.Equal(TestConstants.DefaultClientId, response.ClientInfo.ClientId);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnIssuerInResponse()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();
        var issuer = TestConstants.DefaultIssuer.OriginalString;

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .ReturnsAsync(userClaims);


        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal(issuer, response.Issuer);
    }

    [Fact]
    public async Task ProcessAsync_ShouldPassScopesToUserClaimsProvider()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();
        ICollection<string>? capturedScopes = null;

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .Callback<TenantDefinition, Abblix.Oidc.Server.Features.UserAuthentication.AuthSession, ICollection<string>, ICollection<KeyValuePair<string, RequestedClaimDetails>>?, ClientInfo>(
                (_, _, scopes, _, _) => capturedScopes = scopes)
            .ReturnsAsync(userClaims);


        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.NotNull(capturedScopes);
        Assert.Equal([TestConstants.DefaultScope, Scopes.Profile, Scopes.Email], capturedScopes);
    }

    [Fact]
    public async Task ProcessAsync_ShouldPassAuthSessionToUserClaimsProvider()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();
        Abblix.Oidc.Server.Features.UserAuthentication.AuthSession? capturedSession = null;

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .Callback<TenantDefinition, Abblix.Oidc.Server.Features.UserAuthentication.AuthSession, ICollection<string>, ICollection<KeyValuePair<string, RequestedClaimDetails>>?, ClientInfo>(
                (_, session, _, _, _) => capturedSession = session)
            .ReturnsAsync(userClaims);


        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.NotNull(capturedSession);
        Assert.Equal("user_123", capturedSession.Subject);
        Assert.Equal("session_123", capturedSession.SessionId);
    }

    [Fact]
    public async Task ProcessAsync_WithDifferentUserClaims_ShouldReturnDifferentResponses()
    {
        var validRequest1 = CreateValidUserInfoRequest();
        var userClaims1 = new JsonObject { ["sub"] = "user_1", ["name"] = "User One" };

        var validRequest2 = CreateValidUserInfoRequest();
        var userClaims2 = new JsonObject { ["sub"] = "user_2", ["name"] = "User Two" };


        _userClaimsProvider
            .SetupSequence(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .ReturnsAsync(userClaims1)
            .ReturnsAsync(userClaims2);


        var result1 = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest1);
        var result2 = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest2);

        Assert.True(result1.TryGetSuccess(out var response1));
        Assert.True(result2.TryGetSuccess(out var response2));
        Assert.Equal("user_1", response1.User["sub"]?.GetValue<string>());
        Assert.Equal("user_2", response2.User["sub"]?.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_ShouldCallUserClaimsProviderOnce()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()))
            .ReturnsAsync(userClaims);


        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        _userClaimsProvider.Verify(
            p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.UserAuthentication.AuthSession>(),
                It.IsAny<ICollection<string>>(),
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                It.IsAny<ClientInfo>()),
            Times.Once);
    }

    // OpenID Connect Core 1.0 section 5.3.2: a claim that is not returned "SHOULD NOT be present with a null or empty
    // string value"
    [Fact]
    public async Task ProcessAsync_ClaimWithoutAValue_IsOmitted()
    {
        var validRequest = CreateValidUserInfoRequest();
        var userClaims = new JsonObject
        {
            [IanaClaimTypes.Sub] = "user_123",
            [IanaClaimTypes.Name] = null,
            [IanaClaimTypes.Nickname] = string.Empty,
            [IanaClaimTypes.Email] = "john@example.com",
            [IanaClaimTypes.EmailVerified] = false,
        };

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                validRequest.AuthSession,
                validRequest.AuthContext.Scope,
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>?>(),
                validRequest.ClientInfo))
            .ReturnsAsync(userClaims);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal(
            [IanaClaimTypes.Sub, IanaClaimTypes.Email, IanaClaimTypes.EmailVerified],
            response.User.Select(claim => claim.Key));
    }
}
