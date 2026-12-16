// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Tests.Shared;
using Xunit;

namespace Abblix.SharedSignals.Redis.UnitTests;

// A REAL Redis server, because one server-side conditional write decides between askers. The server is
// shared, so each test names its own claim to keep a collision from reading as a product defect.
public sealed class RedisDeliveryLeaseTests(RedisFixture redis)
{
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);

    private static string NewName() => $"push:{Guid.NewGuid():N}";

    private RedisDeliveryLease NewLease() => new(redis.Connection);

    [Fact]
    public async Task OfTwoInstancesAskingForOneName_ExactlyOneIsAccepted()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var name = NewName();

        // Two lease objects rather than one, because two instances of the application is what this
        // is modelling: they share the server and nothing else.
        var first = NewLease();
        var second = NewLease();

        await using var held = await first.TryAcquireAsync(name, Minute, cancellationToken);
        Assert.NotNull(held);

        Assert.Null(await second.TryAcquireAsync(name, Minute, cancellationToken));

        // A different stream is different work and must not queue behind this one.
        await using var other = await second.TryAcquireAsync(NewName(), Minute, cancellationToken);
        Assert.NotNull(other);
    }

    [Fact]
    public async Task AReleasedClaim_IsTakenByTheOtherInstance()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var name = NewName();
        var first = NewLease();
        var second = NewLease();

        var held = await first.TryAcquireAsync(name, Minute, cancellationToken);
        Assert.NotNull(held);
        await held.DisposeAsync();

        await using var taken = await second.TryAcquireAsync(name, Minute, cancellationToken);
        Assert.NotNull(taken);
    }

    // A pass that overran its deadline releases a name that now belongs to another, so release must compare
    // before deleting.
    [Fact]
    public async Task AClaimReleasedAfterItExpired_LeavesTheSuccessorsStanding()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var name = NewName();
        var first = NewLease();
        var second = NewLease();

        // The server's own clock expires it, so there is no fake clock; the wait is several times the claim.
        var brief = TimeSpan.FromMilliseconds(200);

        var expiring = await first.TryAcquireAsync(name, brief, cancellationToken);
        Assert.NotNull(expiring);

        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);

        await using var successor = await second.TryAcquireAsync(name, Minute, cancellationToken);
        Assert.NotNull(successor);

        await expiring.DisposeAsync();

        Assert.Null(await first.TryAcquireAsync(name, Minute, cancellationToken));
    }
}
