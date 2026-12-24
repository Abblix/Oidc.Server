// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.Storages;

/// <summary>
/// Remembers, per polled request, the earliest moment its client may ask again.
/// </summary>
/// <remarks>
/// Kept apart from the request, so a poll writes nothing the end user's answer owns. With nothing recorded
/// here, the instant set on the request itself decides.
/// </remarks>
public interface IPollScheduleStore
{
    /// <summary>
    /// The earliest moment this request's client may ask again, or null when none is recorded.
    /// </summary>
    /// <param name="key">The storage key naming this request's poll schedule.</param>
    Task<DateTimeOffset?> TryGetNextPollAtAsync(string key);

    /// <summary>
    /// Records the earliest moment this request's client may ask again.
    /// </summary>
    /// <param name="key">The storage key naming this request's poll schedule.</param>
    /// <param name="nextPollAt">The instant before which the client is told to slow down.</param>
    /// <param name="expiresIn">What the request has left, so the entry cannot outlive it.</param>
    Task SetNextPollAtAsync(string key, DateTimeOffset nextPollAt, TimeSpan expiresIn);
}
