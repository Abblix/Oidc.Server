// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession.Validation;

public class PostLogoutRedirectUrisValidatorTests
{
    private readonly PostLogoutRedirectUrisValidator _validator;

    public PostLogoutRedirectUrisValidatorTests()
    {
        var logger = new Mock<ILogger<PostLogoutRedirectUrisValidator>>();
        _validator = new PostLogoutRedirectUrisValidator(logger.Object);
    }

    private static EndSessionValidationContext CreateContext(
        Uri? postLogoutRedirectUri = null,
        ClientInfo? clientInfo = null)
    {
        var request = new EndSessionRequest
        {
            PostLogoutRedirectUri = postLogoutRedirectUri,
        };
        var context = new EndSessionValidationContext(request);
        if (clientInfo != null)
        {
            context.ClientInfo = clientInfo;
        }
        return context;
    }

    private static ClientInfo CreateClientInfo(params string[] postLogoutRedirectUris)
    {
        return new (TestConstants.DefaultClientId)
        {
            PostLogoutRedirectUris = postLogoutRedirectUris.Select(uri => new Uri(uri)).ToArray(),
        };
    }

    [Fact]
    public async Task ValidateAsync_WithoutRedirectUri_ShouldSucceed()
    {
        var context = CreateContext(postLogoutRedirectUri: null);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_WithValidRedirectUri_ShouldSucceed()
    {
        var redirectUri = new Uri("https://client.example.com/logout");
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_WithUnregisteredRedirectUri_ShouldReturnError()
    {
        var redirectUri = new Uri("https://unregistered.example.com/logout");
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("not valid", error.ErrorDescription);
    }

    // OpenID Connect RP-Initiated Logout 1.0 section 3 rules out a redirect nothing confirms; the logout goes on
    // without the address and without the state that goes back to it
    [Fact]
    public async Task ARedirectWithNoClientNamed_IsDroppedAndTheLogoutGoesOn()
    {
        var context = CreateContext(new Uri("https://client.example.com/logout"), clientInfo: null);
        context.Request = context.Request with { State = "af0ifjsldkj" };

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Null(context.Request.PostLogoutRedirectUri);
        Assert.Null(context.Request.State);
    }

    [Fact]
    public async Task ValidateAsync_WithExactMatchRequired_ShouldValidateExactly()
    {
        var redirectUri = new Uri("https://client.example.com/logout?param=value");
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleRegisteredUris_ShouldMatchAny()
    {
        var redirectUri = new Uri("https://client.example.com/logout2");
        var clientInfo = CreateClientInfo(
            "https://client.example.com/logout1",
            "https://client.example.com/logout2",
            "https://client.example.com/logout3");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    // RFC 3986: the scheme and host are case-insensitive, the path is not
    [Fact]
    public async Task ValidateAsync_ShouldBeCaseSensitiveForPath()
    {
        var redirectUri = new Uri("https://client.example.com/Logout");
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldBeCaseInsensitiveForSchemeAndHost()
    {
        var redirectUri = new Uri("HTTPS://CLIENT.EXAMPLE.COM/logout");
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    // The exact comparison covers the fragment and user information too
    [Theory]
    [InlineData("https://client.example.com/logout#fragment")]
    [InlineData("https://user@client.example.com/logout")]
    public async Task ValidateAsync_WithFragmentOrUserInfo_ShouldReturnError(string requested)
    {
        var redirectUri = new Uri(requested);
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithTrailingSlash_ShouldNotMatch()
    {
        var redirectUri = new Uri("https://client.example.com/logout/");
        var clientInfo = CreateClientInfo("https://client.example.com/logout");
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyRegisteredUris_ShouldReturnError()
    {
        var redirectUri = new Uri("https://client.example.com/logout");
        var clientInfo = CreateClientInfo();
        var context = CreateContext(redirectUri, clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }
}
