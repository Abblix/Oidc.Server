// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json;
using Abblix.Jwt.ExternalKeys;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Microsoft.Extensions.Logging;

namespace Abblix.Jwt.Azure;

/// <summary>
/// Keeps the key ring in an Azure Blob Storage container, one blob per key.
/// </summary>
/// <remarks>
/// The backend is chosen for one primitive: an upload with <c>If-None-Match: *</c> succeeds only if the blob does
/// not exist, answering 409 otherwise. That is the ring's insert-if-absent, done by the store, so pods settle who
/// mints a period without a lock service or leader election.
/// <para>
/// A blob holds a JWE the server sealed to the vault's key, so the container holds ciphertext and never a secret.
/// Storage-side encryption is a second layer, not the one the design leans on.
/// </para>
/// </remarks>
internal sealed partial class BlobKeyRingStore(ILogger<BlobKeyRingStore> logger, BlobContainerClient container)
    : IKeyRingStore
{
    /// <inheritdoc />
    public Task<IReadOnlyList<StoredKey>> LoadAsync(CancellationToken cancellationToken)
        => AzureFailure.Classified<IReadOnlyList<StoredKey>>(
            "read the key ring", () => LoadCoreAsync(cancellationToken), cancellationToken);

    private async Task<IReadOnlyList<StoredKey>> LoadCoreAsync(CancellationToken cancellationToken)
    {
        // A ring nobody has minted into yet is the normal bootstrap: the first pod is meant to find it empty.
        await container.CreateIfNotExistsAsync(cancellationToken: cancellationToken);

        var entries = new List<StoredKey>();
        await foreach (var blob in container.GetBlobsAsync(cancellationToken: cancellationToken))
        {
            if (await ReadAsync(blob.Name, cancellationToken) is { } entry)
                entries.Add(entry);
        }

        return entries;
    }

    /// <inheritdoc />
    public Task<bool> TryAddAsync(StoredKey key, CancellationToken cancellationToken)
        => AzureFailure.Classified(
            "add a key to the ring", () => TryAddCoreAsync(key, cancellationToken), cancellationToken);

    private async Task<bool> TryAddCoreAsync(StoredKey key, CancellationToken cancellationToken)
    {
        await container.CreateIfNotExistsAsync(cancellationToken: cancellationToken);

        var payload = JsonSerializer.SerializeToUtf8Bytes(new BlobEntry(key.Jwe, key.CreatedAt));
        using var content = new MemoryStream(payload, writable: false);

        try
        {
            // If-None-Match: * is the whole coordination: it uploads only when the blob is absent, so two pods
            // minting the same period cannot both win.
            await container.GetBlobClient(key.Id).UploadAsync(
                content,
                new BlobUploadOptions { Conditions = new BlobRequestConditions { IfNoneMatch = ETag.All } },
                cancellationToken);

            LogPeriodMinted(key.Id);
            return true;
        }
        catch (RequestFailedException failure)
            when (failure.Status == (int)HttpStatusCode.Conflict
                  && failure.ErrorCode == BlobErrorCode.BlobAlreadyExists)
        {
            // Another pod minted this period first. Matched by error code, as 409 also means ContainerBeingDeleted and
            // others, where dropping the key would leave the period with none.
            LogMintRaceLost(key.Id);
            return false;
        }
    }

    /// <inheritdoc />
    public Task RemoveAsync(string id, CancellationToken cancellationToken)
        => AzureFailure.Classified(
            "remove a key from the ring",
            async () =>
            {
                try
                {
                    await container.GetBlobClient(id).DeleteAsync(cancellationToken: cancellationToken);
                }
                catch (RequestFailedException failure)
                    when (failure.Status == (int)HttpStatusCode.NotFound
                          && failure.ErrorCode == BlobErrorCode.BlobNotFound)
                {
                    // Removing an already-gone key is fine, but the SDK's delete-if-exists would also swallow a missing
                    // container and report a retirement where nothing was retired.
                }

                return true;
            },
            cancellationToken);

    /// <summary>Reads one entry, tolerating one deleted between the listing and the read.</summary>
    private async Task<StoredKey?> ReadAsync(string id, CancellationToken cancellationToken)
    {
        try
        {
            var content = await container.GetBlobClient(id).DownloadContentAsync(cancellationToken);
            var entry = content.Value.Content.ToObjectFromJson<BlobEntry>()
                ?? throw new InvalidOperationException($"The key ring entry '{id}' holds no readable content.");

            return new StoredKey { Id = id, Jwe = entry.Jwe, CreatedAt = entry.CreatedAt };
        }
        catch (RequestFailedException failure)
            when (failure.Status == (int)HttpStatusCode.NotFound
                  && failure.ErrorCode == BlobErrorCode.BlobNotFound)
        {
            // Retired between listing and read. Matched by error code: a removed container also answers 404, and reading
            // it as absent would hand back an empty ring, which starts minting a fresh period over an unread one.
            return null;
        }
    }

    /// <summary>
    /// One ring entry as it sits in a blob: ciphertext and a timestamp. The store learns nothing about the key,
    /// and could not open it if it tried.
    /// </summary>
    private sealed record BlobEntry(string Jwe, DateTimeOffset CreatedAt);
}
