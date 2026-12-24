// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A revocation answers a request the same way whether its tokens are fetched or pushed.
public partial class BackChannelAuthenticationTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_push_delivery_follows_a_revocation_of_the_subject(bool cutoffAfterTheSession)
    {
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);
        var authRequestId = await InitiateAsync(client, discovery, ciba, RequestedDetails, NotificationToken);

        var now = ClockOf(host).GetUtcNow();
        var sessionBegan = now.AddHours(-1);
        await RevokerOf(host).RevokeSubjectAsync(
            LoginHint,
            cutoffAfterTheSession ? now : sessionBegan.AddHours(-1),
            TestContext.Current.CancellationToken);

        await CompleteWithSessionAsync(host, authRequestId, sessionBegan);

        var payload = Assert.Single(deliveries.Received).Payload;
        if (cutoffAfterTheSession)
            AssertRefused(payload, authRequestId);
        else
            Assert.NotNull(payload[ResponseParameters.AccessToken]);

        await AssertTheRequestIsGoneAsync(host, authRequestId);
    }

    [Fact]
    public async Task A_push_delivery_follows_a_revocation_of_the_session()
    {
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);
        var authRequestId = await InitiateAsync(client, discovery, ciba, RequestedDetails, NotificationToken);

        var sessionId = await CompletingSessionIdAsync(host, authRequestId);
        await RevokerOf(host).RevokeSessionAsync(
            sessionId, cancellationToken: TestContext.Current.CancellationToken);

        await CompleteWithSessionAsync(host, authRequestId, ClockOf(host).GetUtcNow().AddHours(-1));

        AssertRefused(Assert.Single(deliveries.Received).Payload, authRequestId);
        await AssertTheRequestIsGoneAsync(host, authRequestId);
    }

    [Fact]
    public async Task A_redemption_follows_a_revocation_of_the_subject()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);
        var authRequestId = await InitiateAsync(client, discovery, ciba);

        await RevokerOf(host).RevokeSubjectAsync(
            LoginHint, cancellationToken: TestContext.Current.CancellationToken);
        await CompleteWithSessionAsync(host, authRequestId, ClockOf(host).GetUtcNow().AddHours(-1));

        var response = await RedeemAsync(client, discovery, ciba, authRequestId);
        var body = await ReadJsonAsync(response);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, body[ResponseParameters.Error]!.GetValue<string>());
    }

    // The push error payload of CIBA Core 1.0 section 12, and no token beside it.
    private static void AssertRefused(
        JsonObject payload, string authenticationRequestId, string error = ErrorCodes.AccessDenied)
    {
        Assert.Equal(error, payload[BackChannelPushErrorNotificationRequest.Parameters.Error]!.GetValue<string>());
        Assert.Equal(authenticationRequestId, payload[BackChannelPushErrorNotificationRequest.Parameters.AuthReqId]!.GetValue<string>());
        Assert.False(payload.ContainsKey(BackChannelPushNotificationRequest.Parameters.AccessToken));
    }

    private static async Task<string> CompletingSessionIdAsync(
        WebApplicationFactory<Program> host, string authenticationRequestId)
    {
        using var scope = host.Services.CreateScope();
        var stored = await scope.ServiceProvider
            .GetRequiredService<IBackChannelRequestStorage>()
            .TryGetAsync(authenticationRequestId);

        Assert.NotNull(stored);
        return stored.AuthorizedGrant.AuthSession.SessionId;
    }

    /// <summary>
    /// Completes the request as the end user it reached, in a session begun at the given moment.
    /// </summary>
    private static async Task CompleteWithSessionAsync(
        WebApplicationFactory<Program> host, string authenticationRequestId, DateTimeOffset sessionBegan)
    {
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();

        var stored = await storage.TryGetAsync(authenticationRequestId);
        Assert.NotNull(stored);

        var session = stored.AuthorizedGrant.AuthSession with { AuthenticationTime = sessionBegan };
        var completed = stored with
        {
            AuthorizedGrant = new AuthorizedGrant(session, stored.AuthorizedGrant.Context),
        };

        await scope.ServiceProvider
            .GetRequiredService<IAuthenticationCompletionHandler>()
            .CompleteAsync(authenticationRequestId, completed, TimeSpan.FromMinutes(5));
    }

    private static async Task AssertTheRequestIsGoneAsync(
        WebApplicationFactory<Program> host, string authenticationRequestId)
    {
        using var scope = host.Services.CreateScope();
        var storage = scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>();
        Assert.Null(await storage.TryGetAsync(authenticationRequestId));
    }

    private static ITokenRevoker RevokerOf(WebApplicationFactory<Program> host)
        => host.Services.GetRequiredService<ITokenRevoker>();

    private static TimeProvider ClockOf(WebApplicationFactory<Program> host)
        => host.Services.GetRequiredService<TimeProvider>();
}
