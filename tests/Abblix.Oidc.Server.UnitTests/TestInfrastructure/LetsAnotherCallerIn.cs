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
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Tests.Shared;
using Moq;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// Runs another caller's whole cycle inside one operation on a key, once, so the ordering that loses data happens
// deterministically. Each hook disarms on use, so the other caller does not recurse
public sealed class LetsAnotherCallerIn
{
    private readonly string _watched;
    private Func<Task>? _onRead;
    private Func<Task>? _onClaim;
    private Func<Task>? _onRemoval;

    public LetsAnotherCallerIn(IEntityStorage inner, string watched)
    {
        _watched = watched;
        var mock = EntityStorageMock.Over(inner);

        mock.Setup(s => s.GetAsync<It.IsAnyType>(_watched, It.IsAny<bool>(), It.IsAny<CancellationToken?>()))
            .Returns(EntityStorageMock.After(inner, (_, _) => RunOnce(ref _onRead)));

        mock.Setup(s => s.TrySetIfAbsentAsync(
                _watched,
                It.IsAny<It.IsAnyType>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<CancellationToken?>()))
            .Returns(EntityStorageMock.After(inner, (_, _) => RunOnce(ref _onClaim)));

        mock.Setup(s => s.RemoveAsync(_watched, It.IsAny<CancellationToken?>()))
            .Returns(EntityStorageMock.Before(inner, _ => RunOnce(ref _onRemoval)));

        Storage = mock.Object;
    }

    public IEntityStorage Storage { get; }

    // For a read-modify-write: runs before the next read of the watched key answers
    public void OnNextReadOf(Func<Task> other) => _onRead = other;

    // For claiming: runs after the next claim of the watched key is decided, before its caller continues
    public void OnNextClaimOf(Func<Task> other) => _onClaim = other;

    // For a caller clearing several keys: runs BEFORE the next removal, when that caller has decided how far to go
    public void OnNextRemovalOf(Func<Task> other) => _onRemoval = other;

    private static Task RunOnce(ref Func<Task>? hook)
        => Interlocked.Exchange(ref hook, null) is { } other ? other() : Task.CompletedTask;
}
