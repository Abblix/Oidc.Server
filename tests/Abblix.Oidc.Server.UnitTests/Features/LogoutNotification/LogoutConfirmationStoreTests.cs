// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Storages.Proto;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.LogoutNotification;

public class LogoutConfirmationStoreTests
{
    private const string SessionId = "session-1";
    private const string AnotherSessionId = "session-2";

    // How far the timed row stays from the expiry it crosses, so an overrunning delay cannot decide the outcome.
    private static readonly TimeSpan Margin = TimeSpan.FromMilliseconds(300);

    private readonly OidcOptions _options = new();
    private readonly LogoutConfirmationStore _store;

    public LogoutConfirmationStoreTests()
    {
        // The protobuf serializer, which a deployment's own serializer tries first for these records.
        var storage = new DistributedCacheStorage(
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
            new ProtobufSerializer());

        _store = new LogoutConfirmationStore(storage, new EntityStorageKeyFactory(), Options.Create(_options));
    }

    [Fact]
    public async Task TheIssuedValue_AnswersItsSession()
    {
        var confirmation = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, confirmation));
    }

    // Spent on use, so a confirmation captured from a page cannot be replayed.
    [Fact]
    public async Task AnAnsweredQuestion_IsSpent()
    {
        var confirmation = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, confirmation));
        Assert.False(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, confirmation));
    }

    [Fact]
    public async Task AnAnswerFromAnotherSession_IsNotAnAnswer()
    {
        var mine = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);
        await _store.IssueAsync(SingleIssuer.Tenant, AnotherSessionId);

        Assert.False(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, AnotherSessionId, mine));
        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, mine));
    }

    // A wrong value leaves the question standing, so whoever sends one cannot stop the end user answering.
    [Theory]
    [InlineData("a-value-nobody-issued")]
    [InlineData("")]
    [InlineData(" ")]
    public async Task AValueNobodyIssued_IsNotAnAnswer(string confirmation)
    {
        var outstanding = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.False(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, confirmation));
        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, outstanding));
    }

    // Two empty strings compare equal, so a record holding none would otherwise be answerable by anybody.
    [Fact]
    public async Task AnEmptyValue_AnswersNothing()
    {
        var storage = HoldingOneRecord(new LogoutConfirmation { Confirmation = string.Empty });
        var store = new LogoutConfirmationStore(storage, new EntityStorageKeyFactory(), Options.Create(_options));

        Assert.False(await store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, string.Empty));
    }

    [Fact]
    public async Task ASessionNobodyAsked_HasNoAnswer()
    {
        var confirmation = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.False(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, AnotherSessionId, confirmation));
    }

    // Anyone can make a browser reach the logout address: a fresh value would void the answer of a user still reading.
    [Fact]
    public async Task AskingAgain_IsTheSameQuestion()
    {
        var first = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);
        var second = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.Equal(first, second);
        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, first));
    }

    // The other request runs inside this one's read, the window where reading then writing would issue two values.
    [Fact]
    public async Task TwoOverlappingFirstRequests_AreAskedTheSameQuestion()
    {
        var keyFactory = new EntityStorageKeyFactory();
        var overlapping = new LetsAnotherCallerIn(
            new DistributedCacheStorage(
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                new ProtobufSerializer()),
            keyFactory.LogoutConfirmationKey(SingleIssuer.Tenant, SessionId));
        var store = new LogoutConfirmationStore(overlapping.Storage, keyFactory, Options.Create(_options));

        string? other = null;
        overlapping.OnNextReadOf(async () => other = await store.IssueAsync(SingleIssuer.Tenant, SessionId));

        var mine = await store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.Equal(other, mine);
        Assert.True(await store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, mine));
    }

    // A storage whose write still counts an expired entry that its read does not would otherwise loop for ever.
    [Fact]
    public async Task AStorageThatNeverTakesTheQuestion_FailsTheRequest()
    {
        var storage = new Mock<IEntityStorage>(MockBehavior.Strict);
        storage
            .Setup(s => s.GetAsync<LogoutConfirmation>(It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<CancellationToken?>()))
            .ReturnsAsync((LogoutConfirmation?)null);
        storage
            .Setup(s => s.TrySetIfAbsentAsync(
                It.IsAny<string>(),
                It.IsAny<LogoutConfirmation>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<CancellationToken?>()))
            .ReturnsAsync(false);
        var store = new LogoutConfirmationStore(storage.Object, new EntityStorageKeyFactory(), Options.Create(_options));

        // On a thread of its own and with a deadline, so an issuing that never ends fails the test instead of the run
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Task.Run(() => store.IssueAsync(SingleIssuer.Tenant, SessionId), TestContext.Current.CancellationToken)
                .WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AskingAfterAnAnswer_IssuesAfresh()
    {
        var answered = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);
        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, answered));

        var next = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        Assert.NotEqual(answered, next);
        Assert.False(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, answered));
        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, next));
    }

    [Fact]
    public async Task AskingAgain_DoesNotExtendTheQuestion()
    {
        // Extending a question's life takes a write, and this storage has none set up. Waiting out an expiry instead
        // would rest on delays that overrun on a busy machine.
        var storage = HoldingOneRecord(new LogoutConfirmation { Confirmation = "the-standing-question" });
        var store = new LogoutConfirmationStore(storage, new EntityStorageKeyFactory(), Options.Create(_options));

        Assert.Equal("the-standing-question", await store.IssueAsync(SingleIssuer.Tenant, SessionId));
    }

    [Fact]
    public async Task AQuestion_StopsCountingAfterItsLifetime()
    {
        // The shipped lifetime, which no row waits out, so this half stays answerable while its sibling goes
        // stale. Setting one here would say a number that only has to be large.
        var stillGood = await _store.IssueAsync(SingleIssuer.Tenant, SessionId);

        // The same store, so the only difference between the two halves is how long the question was good for.
        _options.LogoutConfirmationLifetime = Margin;
        var goneStale = await _store.IssueAsync(SingleIssuer.Tenant, AnotherSessionId);

        // One margin past the end of the short question and nowhere near the end of the long one.
        await Task.Delay(Margin + Margin, TestContext.Current.CancellationToken);

        // The control: the delay alone does not make an answer stop counting, so the refusal below is the
        // lifetime and not the wait.
        Assert.True(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, SessionId, stillGood));
        Assert.False(await _store.RedeemLogoutConfirmationAsync(SingleIssuer.Tenant, AnotherSessionId, goneStale));
    }

    [Fact]
    public async Task ALifetimeOfZero_IsRefusedByTheStorage()
    {
        _options.LogoutConfirmationLifetime = TimeSpan.Zero;

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => _store.IssueAsync(SingleIssuer.Tenant, SessionId));
    }

    // Strict with no write set up, so a path that writes faults instead of passing.
    private static IEntityStorage HoldingOneRecord(LogoutConfirmation held)
    {
        var storage = new Mock<IEntityStorage>(MockBehavior.Strict);
        storage
            .Setup(s => s.GetAsync<LogoutConfirmation>(It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<CancellationToken?>()))
            .ReturnsAsync(held);
        storage
            .Setup(s => s.RemoveAsync(It.IsAny<string>(), It.IsAny<CancellationToken?>()))
            .Returns(Task.CompletedTask);

        return storage.Object;
    }
}
