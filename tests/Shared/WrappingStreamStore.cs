// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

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
