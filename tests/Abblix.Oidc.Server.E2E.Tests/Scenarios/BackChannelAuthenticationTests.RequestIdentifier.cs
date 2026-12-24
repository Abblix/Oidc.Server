// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using System.Net;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// How a host learns the auth_req_id its end user answers for, as the example in IUserDeviceAuthenticationHandler shows.
public partial class BackChannelAuthenticationTests
{
    [Fact]
    public async Task A_host_finds_the_request_its_end_user_answers_by_the_session_it_named()
    {
        var identifiers = new Identifiers();
        var device = new Device();
        await using var ciba = CreateCibaHost();
        await using var host = ciba.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(identifiers);
            services.Decorate<IBackChannelRequestStorage, RecordingRequestStorage>();
            services.Replace(ServiceDescriptor.Singleton<IUserDeviceAuthenticationHandler>(
                new NotifyingHandler(device, LoginHint)));
        }));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterCibaClientAsync(client, discovery);
        var issued = await InitiateAsync(client, discovery, registered);

        await CompleteAsync(host, identifiers[Assert.Single(device.Notified)], "[]");

        using var response = await RedeemAsync(client, discovery, registered, issued);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}

file sealed class Identifiers : ConcurrentDictionary<string, string>;

/// <summary>The device of the end user, which keeps the session id each notification carried.</summary>
file sealed class Device
{
    public List<string> Notified { get; } = [];
}

file sealed class NotifyingHandler(Device device, string subject) : IUserDeviceAuthenticationHandler
{
    public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
        TenantDefinition tenant, ValidBackChannelAuthenticationRequest request)
    {
        var sessionId = Guid.NewGuid().ToString("N");
        device.Notified.Add(sessionId);
        return Task.FromResult<Result<AuthSession, OidcError>>(
            new AuthSession(subject, sessionId, DateTimeOffset.UnixEpoch, "e2e-test"));
    }
}

file sealed class RecordingRequestStorage(IBackChannelRequestStorage inner, Identifiers identifiers)
    : IBackChannelRequestStorage
{
    public async Task<string> StoreAsync(
        TenantDefinition tenant, BackChannelAuthenticationRequest authenticationRequest, TimeSpan expiresIn)
    {
        var authReqId = await inner.StoreAsync(tenant, authenticationRequest, expiresIn);
        identifiers[authenticationRequest.AuthorizedGrant.AuthSession.SessionId] = authReqId;
        return authReqId;
    }

    public Task<BackChannelAuthenticationRequest?> TryGetAsync(TenantDefinition tenant, string authenticationRequestId)
        => inner.TryGetAsync(tenant, authenticationRequestId);

    public Task UpdateAsync(
        TenantDefinition tenant, string requestId, BackChannelAuthenticationRequest request, TimeSpan expiresIn)
        => inner.UpdateAsync(tenant, requestId, request, expiresIn);

    public Task<BackChannelAuthenticationRequest?> TryRemoveAsync(TenantDefinition tenant, string authenticationRequestId)
        => inner.TryRemoveAsync(tenant, authenticationRequestId);
}
