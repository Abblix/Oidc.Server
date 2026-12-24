// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.Storages;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

/// <summary>
/// Holds the first read of one key after it has its answer, so a second caller can be let in between that read and
/// the write that follows it.
/// </summary>
internal sealed class HeldReadStorage(IEntityStorage inner, string heldKey) : IEntityStorage
{
    private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _reads;

    public void Release() => _release.SetResult();

    public async Task<T?> GetAsync<T>(string key, bool removeOnRetrieval, CancellationToken? token = null)
    {
        var value = await inner.GetAsync<T>(key, removeOnRetrieval, token);
        if (key == heldKey && Interlocked.Increment(ref _reads) == 1)
            await _release.Task.WaitAsync(token ?? CancellationToken.None);

        return value;
    }

    public Task SetAsync<T>(string key, T value, StorageOptions options, CancellationToken? token = null)
        => inner.SetAsync(key, value, options, token);

    public Task RemoveAsync(string key, CancellationToken? token = null)
        => inner.RemoveAsync(key, token);
}
