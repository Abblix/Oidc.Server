// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using CibaResponse = Abblix.Oidc.Server.Model.BackChannelAuthenticationSuccess.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 5.5.1.1: an essential acr that cannot be met is "a failed authentication attempt",
// which CIBA Core 1.0 section 11 answers with access_denied.
public partial class BackChannelAuthenticationTests
{
    private const string Loa1 = "urn:example:loa1";
    private const string Loa3 = "urn:example:loa3";

    private const string RequiringLoa3 =
        """{"id_token":{"acr":{"essential":true,"values":["urn:example:loa3"]}}}""";

    /// <summary>How the host answers for the end user.</summary>
    public enum Answer
    {
        /// <summary>With the stored record, the session replaced, which is what the documentation shows.</summary>
        OnTheStoredRecord,

        /// <summary>With a record of its own, built from the constructor alone.</summary>
        OnARecordOfItsOwn,

        /// <summary>By writing the record into the storage, past the completion handler.</summary>
        IntoTheStorage,
    }

    [Theory]
    [InlineData(Loa1, Answer.OnTheStoredRecord)]
    [InlineData(null, Answer.OnTheStoredRecord)]
    [InlineData("", Answer.OnTheStoredRecord)]
    [InlineData(Loa1, Answer.OnARecordOfItsOwn)]
    [InlineData(Loa1, Answer.IntoTheStorage)]
    public async Task An_authentication_at_a_level_the_request_does_not_accept_is_denied(string? level, Answer answer)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);
        var authRequestId = await StartAsync(client, discovery, ciba, (CibaParameters.Claims, RequiringLoa3));

        await AnswerAsync(host, authRequestId, answer, SessionAt(level));

        await AssertDeniedAsync(await RedeemAsync(client, discovery, ciba, authRequestId));
    }

    [Theory]
    [InlineData(CibaParameters.Claims, RequiringLoa3, Loa3, Answer.OnTheStoredRecord)]
    [InlineData(CibaParameters.Claims, RequiringLoa3, Loa3, Answer.OnARecordOfItsOwn)]
    [InlineData(CibaParameters.Claims, RequiringLoa3, Loa3, Answer.IntoTheStorage)]
    [InlineData(CibaParameters.Claims, """{"id_token":{"acr":{"values":["urn:example:loa3"]}}}""", Loa1, Answer.OnTheStoredRecord)]
    [InlineData(CibaParameters.AcrValues, Loa3, Loa1, Answer.OnTheStoredRecord)]
    public async Task An_authentication_the_request_accepts_is_redeemed(
        string parameter, string value, string level, Answer answer)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);
        var authRequestId = await StartAsync(client, discovery, ciba, (parameter, value));

        await AnswerAsync(host, authRequestId, answer, SessionAt(level));

        using var response = await RedeemAsync(client, discovery, ciba, authRequestId);
        var body = await ReadJsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode}: {body}");
        Assert.NotNull(body["id_token"]);
    }

    [Theory]
    [InlineData(Loa1, Answer.OnTheStoredRecord, false)]
    [InlineData(Loa1, Answer.OnARecordOfItsOwn, false)]
    [InlineData(Loa3, Answer.OnTheStoredRecord, true)]
    [InlineData(Loa3, Answer.OnARecordOfItsOwn, true)]
    public async Task A_push_client_is_delivered_tokens_only_at_a_level_its_request_accepts(
        string level, Answer answer, bool delivered)
    {
        var deliveries = new NotificationRecorder();
        await using var host = CreateCibaHost(deliveries);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterPushCibaClientAsync(client, discovery);
        var authRequestId = await StartAsync(
            client,
            discovery,
            ciba,
            (CibaParameters.Claims, RequiringLoa3),
            (CibaParameters.ClientNotificationToken, NotificationToken));

        await AnswerAsync(host, authRequestId, answer, SessionAt(level));

        var delivery = Assert.Single(deliveries.Received);
        Assert.Equal(NotificationToken, delivery.BearerToken);
        if (delivered)
            Assert.NotNull(delivery.Payload[ResponseParameters.AccessToken]);
        else
            AssertRefused(delivery.Payload, authRequestId);
        Assert.Null(await StoredAsync(host, authRequestId));
    }

    [Fact]
    public async Task A_request_whose_acr_no_level_can_meet_is_refused_on_arrival()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        using var response = await PostAsync(client, discovery, ciba, (
            CibaParameters.Claims,
            """{"id_token":{"acr":{"essential":true,"value":"urn:example:loa1","values":["urn:example:loa3"]}}}"""));

        var body = await ReadJsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.InvalidRequest, body[ResponseParameters.Error]!.GetValue<string>());
    }

    // The record the host answers with does not decide whom the request named or what it asked for
    [Theory]
    [InlineData("somebody-else", null)]
    [InlineData(LoginHint, RequestedDetails)]
    public async Task What_the_request_asked_for_binds_an_answer_on_a_record_of_the_hosts_own(
        string endUser, string? grantedDetails)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);
        var authRequestId = await StartAsync(client, discovery, ciba, (
            CibaParameters.Claims, """{"id_token":{"sub":{"value":"e2e-subject"}}}"""));

        await AnswerAsync(
            host, authRequestId, Answer.OnARecordOfItsOwn, SessionAt(null) with { Subject = endUser }, grantedDetails);

        await AssertDeniedAsync(await RedeemAsync(client, discovery, ciba, authRequestId));
    }

    [Fact]
    public async Task A_grant_naming_another_client_denies_the_request_of_the_client_that_asked()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var asking = await RegisterCibaClientAsync(client, discovery);
        var named = await RegisterCibaClientAsync(client, discovery);
        var authRequestId = await StartAsync(client, discovery, asking);

        await AnswerAsync(
            host, authRequestId, Answer.OnTheStoredRecord, SessionAt(null), clientId: named.ClientId);

        await AssertDeniedAsync(await RedeemAsync(client, discovery, asking, authRequestId));
    }

    private static AuthSession SessionAt(string? level)
        => new(LoginHint, Guid.NewGuid().ToString("N"), TimeProvider.System.GetUtcNow(), "e2e-test")
        {
            AuthContextClassRef = level,
        };

    private static async Task AssertDeniedAsync(HttpResponseMessage response)
    {
        using (response)
        {
            var body = await ReadJsonAsync(response);
            Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
            Assert.Equal(ErrorCodes.AccessDenied, body[ResponseParameters.Error]!.GetValue<string>());
        }
    }

    private static async Task<StoredRequest?> StoredAsync(WebApplicationFactory<Program> host, string authRequestId)
    {
        using var scope = host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>().TryGetAsync(authRequestId);
    }

    private static async Task AnswerAsync(
        WebApplicationFactory<Program> host,
        string authRequestId,
        Answer answer,
        AuthSession session,
        string? grantedDetails = null,
        string? clientId = null)
    {
        var stored = await StoredAsync(host, authRequestId);
        Assert.NotNull(stored);

        var asked = stored.AuthorizedGrant.Context;
        StoredRequest record;
        if (answer == Answer.OnARecordOfItsOwn)
        {
            var granted = grantedDetails is null ? null : JsonNode.Parse(grantedDetails)!.AsArray();
            var context = new AuthorizationContext(asked.ClientId, asked.Scope, null) { AuthorizationDetails = granted };
            record = new StoredRequest(new AuthorizedGrant(session, context), stored.ExpiresAt);
        }
        else
        {
            var context = asked with { ClientId = clientId ?? asked.ClientId };
            record = stored with { AuthorizedGrant = new AuthorizedGrant(session, context) };
        }

        var lifetime = TimeSpan.FromMinutes(5);
        using var scope = host.Services.CreateScope();
        if (answer == Answer.IntoTheStorage)
        {
            record.Status = BackChannelAuthenticationStatus.Authenticated;
            await scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>()
                .UpdateAsync(authRequestId, record, lifetime);
            return;
        }

        await scope.ServiceProvider.GetRequiredService<IAuthenticationCompletionHandler>()
            .CompleteAsync(authRequestId, record, lifetime);
    }

    private static async Task<string> StartAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        CibaClient ciba,
        params (string Name, string Value)[] parameters)
    {
        using var response = await PostAsync(client, discovery, ciba, parameters);
        var body = await ReadJsonAsync(response);
        Assert.True(response.IsSuccessStatusCode, $"{(int)response.StatusCode}: {body}");
        return body[CibaResponse.AuthenticationRequestId]!.GetValue<string>();
    }

    private static Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        CibaClient ciba,
        params (string Name, string Value)[] parameters)
    {
        var form = new Dictionary<string, string>
        {
            [CibaParameters.Scope] = Scopes.OpenId,
            [CibaParameters.LoginHint] = LoginHint,
            [ClientRequest.Parameters.ClientId] = ciba.ClientId,
            [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
        };
        foreach (var (name, value) in parameters)
            form[name] = value;

        return FormPostHelpers.PostFormAsync(client, discovery.BackChannelAuthenticationEndpoint!, form);
    }
}
