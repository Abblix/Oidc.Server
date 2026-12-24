// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using System.Globalization;
using System.Net;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using CibaResponse = Abblix.Oidc.Server.Model.BackChannelAuthenticationSuccess.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class BackChannelAuthenticationTests
{
    private static readonly TimeSpan ShortRequestedExpiry = TimeSpan.FromSeconds(3);

    /// <summary>How long the host keeps the approval, far past the expiry the client was told.</summary>
    private static readonly TimeSpan ApprovalKeptFor = TimeSpan.FromMinutes(5);

    // CIBA Core 1.0 section 7.1: requested_expiry is a positive integer.
    [Fact]
    public async Task A_requested_expiry_of_zero_is_refused()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.RequestedExpiry] = "0",
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, body[ResponseParameters.Error]!.GetValue<string>());
    }

    // CIBA Core 1.0 section 7.3: "A Client calling the token endpoint with an expired auth_req_id will
    // receive an error", however long the host keeps the approval and whatever expiry its copy names.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_auth_req_id_approved_in_time_expires_when_the_client_was_told(bool polledInTime)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var initiated = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.RequestedExpiry] =
                    ((int)ShortRequestedExpiry.TotalSeconds).ToString(CultureInfo.InvariantCulture),
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            });
        var acknowledgement = await ReadJsonAsync(initiated);
        Assert.Equal((int)ShortRequestedExpiry.TotalSeconds, acknowledgement[CibaResponse.ExpiresIn]!.GetValue<int>());
        var authRequestId = acknowledgement[CibaResponse.AuthenticationRequestId]!.GetValue<string>();

        using (var scope = host.Services.CreateScope())
        {
            var stored = await scope.ServiceProvider
                .GetRequiredService<IBackChannelRequestStorage>().TryGetAsync(authRequestId);
            Assert.NotNull(stored);

            var now = ClockOf(host).GetUtcNow();
            var session = new AuthSession(LoginHint, Guid.NewGuid().ToString("N"), now, "e2e-test");
            var approved = new StoredRequest(
                new AuthorizedGrant(session, stored.AuthorizedGrant.Context), now + ApprovalKeptFor);

            await scope.ServiceProvider
                .GetRequiredService<IAuthenticationCompletionHandler>()
                .CompleteAsync(authRequestId, approved, ApprovalKeptFor);
        }

        if (!polledInTime)
            await Task.Delay(ShortRequestedExpiry + TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);

        var response = await RedeemAsync(client, discovery, ciba, authRequestId);
        var body = await ReadJsonAsync(response);

        if (polledInTime)
        {
            Assert.NotNull(body[ResponseParameters.AccessToken]);
            return;
        }

        Assert.Null(body[ResponseParameters.AccessToken]);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.ExpiredToken, body[ResponseParameters.Error]!.GetValue<string>());
    }
}
