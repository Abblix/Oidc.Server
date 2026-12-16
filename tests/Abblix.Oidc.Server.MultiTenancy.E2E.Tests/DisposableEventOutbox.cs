// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Transmitter;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

internal sealed class DisposableEventOutbox : IEventOutbox, IDisposable
{
    private readonly InMemoryEventOutbox _inner = new();

    public bool Disposed { get; private set; }

    public Task EnqueueAsync(
        string receiverId,
        string streamId,
        OutboxItem item,
        CancellationToken cancellationToken = default)
        => _inner.EnqueueAsync(receiverId, streamId, item, cancellationToken);

    public Task<IReadOnlyList<OutboxItem>> PendingAsync(
        string receiverId,
        string streamId,
        int? maxCount = null,
        CancellationToken cancellationToken = default)
        => _inner.PendingAsync(receiverId, streamId, maxCount, cancellationToken);

    public Task AcknowledgeAsync(
        string receiverId,
        string streamId,
        IReadOnlyCollection<string> jwtIds,
        CancellationToken cancellationToken = default)
        => _inner.AcknowledgeAsync(receiverId, streamId, jwtIds, cancellationToken);

    public Task ClearAsync(string receiverId, string streamId, CancellationToken cancellationToken = default)
        => _inner.ClearAsync(receiverId, streamId, cancellationToken);

    public void Dispose() => Disposed = true;
}
