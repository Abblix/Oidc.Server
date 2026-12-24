// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Transmitter;
using Abblix.Tests.Shared;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

internal sealed class PartitionedWrappingStreamStore(IPartitionedStreamStore inner)
    : WrappingStreamStore(inner), IPartitionedStreamStore
{
    private readonly IPartitionedStreamStore _partitioned = inner;

    public IStreamStore Partition(string partition) => new WrappingStreamStore(_partitioned.Partition(partition));
}
