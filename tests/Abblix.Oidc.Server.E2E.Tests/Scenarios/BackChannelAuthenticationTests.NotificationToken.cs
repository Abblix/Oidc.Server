// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class BackChannelAuthenticationTests
{
    private static readonly RsaJsonWebKey RequestSigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    // CIBA Core 1.0 section 7.1, client_notification_token: "REQUIRED if the Client is registered to use Ping or Push
    // modes." A signed request names it as any other parameter does (section 7.1.1).
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll, false, false, true)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, false, false, false)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, true, false, true)]
    [InlineData(BackchannelTokenDeliveryModes.Push, false, false, false)]
    [InlineData(BackchannelTokenDeliveryModes.Push, true, false, true)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, false, true, true)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, false, true, false)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, true, true, true)]
    [InlineData(BackchannelTokenDeliveryModes.Push, false, true, false)]
    [InlineData(BackchannelTokenDeliveryModes.Push, true, true, true)]
    public async Task A_client_told_of_the_outcome_names_a_notification_token(
        string deliveryMode, bool withToken, bool signed, bool accepted)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterSigningClientAsync(client, discovery, deliveryMode);

        var form = new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = ciba.ClientId,
            [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
        };
        if (signed)
        {
            form[CibaParameters.Request] = await SignedRequestAsync(
                host, discovery, ciba, withToken ? NotificationToken : null);
        }
        else
        {
            form[CibaParameters.Scope] = Scopes.OpenId;
            form[CibaParameters.LoginHint] = LoginHint;
            if (withToken)
                form[CibaParameters.ClientNotificationToken] = NotificationToken;
        }

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.BackChannelAuthenticationEndpoint!, form);

        var body = await ReadJsonAsync(response);
        Assert.True(
            response.StatusCode == (accepted ? HttpStatusCode.OK : HttpStatusCode.BadRequest),
            $"{(int)response.StatusCode}: {body}");
        Assert.Equal(
            accepted ? null : ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    private static async Task<CibaClient> RegisterSigningClientAsync(
        HttpClient client, DiscoveryDocument discovery, string deliveryMode)
    {
        var metadata = new JsonObject
        {
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.BackChannelTokenDeliveryMode] = deliveryMode,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(
                new JsonWebKeySet([RequestSigningKey.Sanitize(includePrivateKeys: false)])),
        };
        if (deliveryMode != BackchannelTokenDeliveryModes.Poll)
            metadata[RegistrationMembers.BackChannelClientNotificationEndpoint] = NotificationEndpoint.AbsoluteUri;

        var registered = await RegisterClientAsync(client, discovery, metadata);
        return new CibaClient(
            registered[RegistrationResponse.ClientId]!.GetValue<string>(),
            registered[RegistrationResponse.ClientSecret]!.GetValue<string>());
    }

    private static async Task<string> SignedRequestAsync(
        WebApplicationFactory<Program> host, DiscoveryDocument discovery, CibaClient ciba, string? notificationToken)
    {
        var now = TimeProvider.System.GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, KeyId = RequestSigningKey.KeyId },
            Payload =
            {
                Issuer = ciba.ClientId,
                Audiences = [discovery.Issuer.OriginalString],
                JwtId = Guid.NewGuid().ToString("N"),
                IssuedAt = now,
                NotBefore = now,
                ExpiresAt = now.AddMinutes(5),
            },
        };
        token.Payload.Json[CibaParameters.Scope] = Scopes.OpenId;
        token.Payload.Json[CibaParameters.LoginHint] = LoginHint;
        if (notificationToken is not null)
            token.Payload.Json[CibaParameters.ClientNotificationToken] = notificationToken;

        return await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, RequestSigningKey);
    }
}
