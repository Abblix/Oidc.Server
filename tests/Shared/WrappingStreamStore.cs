// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.SharedSignals.Transmitter;

namespace Abblix.Tests.Shared;

// Deliberately keeps no partitions of its own, as a logging or metrics wrapper might; a test overrides only what it
// changes.
internal class WrappingStreamStore(IStreamStore inner) : IStreamStore
{
    public IStreamStore Inner => inner;

    public virtual Task<bool> TryCreateAsync(StreamState stream, CancellationToken cancellationToken = default)
        => inner.TryCreateAsync(stream, cancellationToken);

    public virtual Task<StreamState?> FindAsync(
        string receiverId, string streamId, CancellationToken cancellationToken = default)
        => inner.FindAsync(receiverId, streamId, cancellationToken);

    public virtual Task<IReadOnlyList<StreamState>> ListAsync(
        string receiverId, CancellationToken cancellationToken = default)
        => inner.ListAsync(receiverId, cancellationToken);

    public virtual Task<IReadOnlyList<StreamState>> ListAllAsync(CancellationToken cancellationToken = default)
        => inner.ListAllAsync(cancellationToken);

    public virtual Task<bool> UpdateAsync(StreamState stream, CancellationToken cancellationToken = default)
        => inner.UpdateAsync(stream, cancellationToken);

    public virtual Task<bool> DeleteAsync(
        string receiverId, string streamId, CancellationToken cancellationToken = default)
        => inner.DeleteAsync(receiverId, streamId, cancellationToken);
}
