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
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class PingModeValidatorTests
{
    private const string ClientId = "ciba_client_123";
    private const string NotificationToken = "bearer_token_xyz";
    private readonly Uri _notificationEndpoint = new("https://client.example.com/ciba/notify");

    private readonly PingModeValidator _validator = new();

    // CIBA Core 1.0 section 13: an authenticated client that cannot use the flow gets unauthorized_client.
    [Fact]
    public async Task ValidateAsync_PingModeWithHttpEndpoint_ReturnsUnauthorizedClientError()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest { ClientNotificationToken = NotificationToken },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
                BackChannelClientNotificationEndpoint = new Uri("http://client.example.com/ciba/notify"),
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.UnauthorizedClient, Assert.IsType<OidcError>(result).Error);
    }

    [Fact]
    public async Task ValidateAsync_PollMode_ReturnsNull()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest(),
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PushMode_ReturnsNull()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest(),
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PingModeWithTokenAndEndpoint_ReturnsNull()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest
            {
                ClientNotificationToken = NotificationToken,
            },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
                BackChannelClientNotificationEndpoint = _notificationEndpoint,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PingModeWithoutToken_ReturnsInvalidRequestError()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest
            {
                ClientNotificationToken = null,
            },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
                BackChannelClientNotificationEndpoint = _notificationEndpoint,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("client_notification_token", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("required", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // CIBA Core 1.0 section 13: unauthorized_client, not invalid_client, as the client has authenticated.
    [Fact]
    public async Task ValidateAsync_PingModeWithoutEndpoint_ReturnsUnauthorizedClientError()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest
            {
                ClientNotificationToken = NotificationToken,
            },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
                BackChannelClientNotificationEndpoint = null,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Contains("backchannel_client_notification_endpoint", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not configured", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_PingModeWithEmptyToken_ReturnsInvalidRequestError()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest
            {
                ClientNotificationToken = string.Empty,
            },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
                BackChannelClientNotificationEndpoint = _notificationEndpoint,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("client_notification_token", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // The missing token is reported before the missing endpoint: parameters are checked before configuration.
    [Fact]
    public async Task ValidateAsync_PingModeWithoutTokenAndEndpoint_ReturnsInvalidRequestError()
    {
        var context = new BackChannelAuthenticationValidationContext(
            new BackChannelAuthenticationRequest
            {
                ClientNotificationToken = null,
            },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(ClientId)
            {
                BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
                BackChannelClientNotificationEndpoint = null,
            },
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("client_notification_token", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }
}
