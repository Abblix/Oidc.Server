// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

// The CIBA grant handler reads the request on every poll and removes it only on issuance,
// so a status read that consumed it would destroy a pending authentication.
public class BackChannelRequestStorageTests
{
    private const string RequestId = "ciba-req-1";

    // Fixed instant - the storage under test never inspects the timestamps, and TimeProvider is not
    // needed because nothing here evaluates expiry.
    private static readonly DateTimeOffset Instant = new(2026, 7, 2, 0, 0, 0, TimeSpan.Zero);

    private static (BackChannelRequestStorage sut, BackChannelAuthenticationRequest request) CreateSut()
    {
        var idGenerator = new Mock<IAuthenticationRequestIdGenerator>(MockBehavior.Strict);
        idGenerator.Setup(g => g.GenerateAuthenticationRequestId()).Returns(RequestId);

        var sut = new BackChannelRequestStorage(
            new DistributedCacheStorage(
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                new ProtobufSerializer()),
            idGenerator.Object,
            new EntityStorageKeyFactory());

        var grant = new AuthorizedGrant(
            new AuthSession("subject", "session1", Instant, "idp"),
            Context: new AuthorizationContext("client1", [Scopes.OpenId], null));
        var request = new BackChannelAuthenticationRequest(grant, Instant.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };

        return (sut, request);
    }

    // Nothing is appended: the auth_req_id carries no expiry a client could write for itself.
    [Fact]
    public async Task TheIdHandedOut_IsTheGeneratedOne()
    {
        var (sut, request) = CreateSut();

        Assert.Equal(RequestId, await sut.StoreAsync(SingleIssuer.Tenant, request, TimeSpan.FromMinutes(5)));
    }

    [Fact]
    public async Task TryGetAsync_DoesNotConsumeTheRequest()
    {
        var (sut, request) = CreateSut();
        var id = await sut.StoreAsync(SingleIssuer.Tenant, request, TimeSpan.FromMinutes(5));

        var first = await sut.TryGetAsync(SingleIssuer.Tenant, id);
        var second = await sut.TryGetAsync(SingleIssuer.Tenant, id);

        Assert.NotNull(first);
        Assert.NotNull(second);
    }

    [Fact]
    public async Task TryGetAsync_ThenTryRemoveAsync_StillRedeems()
    {
        var (sut, request) = CreateSut();
        var id = await sut.StoreAsync(SingleIssuer.Tenant, request, TimeSpan.FromMinutes(5));

        _ = await sut.TryGetAsync(SingleIssuer.Tenant, id);
        var redeemed = await sut.TryRemoveAsync(SingleIssuer.Tenant, id);

        Assert.NotNull(redeemed);
    }

    [Fact]
    public async Task TryRemoveAsync_ConsumesTheRequest()
    {
        var (sut, request) = CreateSut();
        var id = await sut.StoreAsync(SingleIssuer.Tenant, request, TimeSpan.FromMinutes(5));

        var redeemed = await sut.TryRemoveAsync(SingleIssuer.Tenant, id);
        var afterRemoval = await sut.TryGetAsync(SingleIssuer.Tenant, id);

        Assert.NotNull(redeemed);
        Assert.Null(afterRemoval);
    }
}
