// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.Storages;

/// <summary>
/// Makes a check and the write that depends on it one step for the callers of this process sharing a key.
/// </summary>
/// <remarks>
/// Keys share a fixed set of locks, so nothing is kept per key; the body must not take the same gate again.
/// </remarks>
internal sealed class StripedGate
{
	private readonly SemaphoreSlim[] _stripes =
		[.. Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1))];

	/// <summary>
	/// Runs <paramref name="body"/> while no other body runs under <paramref name="key"/>.
	/// </summary>
	/// <param name="key">The key the bodies are serialized by.</param>
	/// <param name="body">The check and the write.</param>
	/// <param name="token">Cancels the wait.</param>
	public async Task<T> HoldAsync<T>(string key, Func<Task<T>> body, CancellationToken token = default)
	{
		var stripe = _stripes[(uint)string.GetHashCode(key, StringComparison.Ordinal) % (uint)_stripes.Length];
		await stripe.WaitAsync(token);
		try
		{
			return await body();
		}
		finally
		{
			stripe.Release();
		}
	}
}
