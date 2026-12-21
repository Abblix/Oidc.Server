// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using Abblix.SharedSignals.Transmitter;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

internal sealed class PartitionedMemoryStreamStore : IPartitionedStreamStore
{
    private readonly InMemoryStreamStore _own = new();
    private readonly ConcurrentDictionary<string, InMemoryStreamStore> _partitions = new(StringComparer.Ordinal);

    public IReadOnlyDictionary<string, InMemoryStreamStore> Partitions => _partitions;

    public IStreamStore Partition(string partition) => _partitions.GetOrAdd(partition, _ => new InMemoryStreamStore());

    public Task<bool> TryCreateAsync(StreamState stream, CancellationToken cancellationToken = default)
        => _own.TryCreateAsync(stream, cancellationToken);

    public Task<StreamState?> FindAsync(string receiverId, string streamId, CancellationToken cancellationToken = default)
        => _own.FindAsync(receiverId, streamId, cancellationToken);

    public Task<IReadOnlyList<StreamState>> ListAsync(string receiverId, CancellationToken cancellationToken = default)
        => _own.ListAsync(receiverId, cancellationToken);

    public Task<IReadOnlyList<StreamState>> ListAllAsync(CancellationToken cancellationToken = default)
        => _own.ListAllAsync(cancellationToken);

    public Task<bool> UpdateAsync(StreamState stream, CancellationToken cancellationToken = default)
        => _own.UpdateAsync(stream, cancellationToken);

    public Task<bool> DeleteAsync(string receiverId, string streamId, CancellationToken cancellationToken = default)
        => _own.DeleteAsync(receiverId, streamId, cancellationToken);
}
