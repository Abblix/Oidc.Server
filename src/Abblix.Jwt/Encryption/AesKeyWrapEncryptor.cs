// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;

namespace Abblix.Jwt.Encryption;

/// <summary>
/// AES Key Wrap encryption implementation for JWE (JSON Web Encryption).
/// Wraps and unwraps Content Encryption Keys (CEK) with the RFC 3394 AES Key Wrap algorithm.
/// Implements RFC 7518 Section 4.4 (Key Wrapping with AES Key Wrap).
/// </summary>
/// <remarks>
/// Supports A128KW, A192KW, and A256KW using 128-bit, 192-bit, and 256-bit keys respectively.
/// Unlike AES-GCM key wrapping there are no extra header parameters: the JWE Encrypted Key is the
/// RFC 3394 wrapped CEK alone, and integrity comes from the construction's own check register.
/// This is a stateless service that can be registered as a singleton in DI.
/// </remarks>
internal sealed class AesKeyWrapEncryptor(string algorithm) : SizedAesKeyEncryptor(algorithm, KeySizeOf(algorithm))
{
	private static int KeySizeOf(string algorithm) => algorithm switch
	{
		EncryptionAlgorithms.KeyManagement.Aes128KW => 16,

		EncryptionAlgorithms.KeyManagement.Aes192KW => 24,

		EncryptionAlgorithms.KeyManagement.Aes256KW => 32,

		_ => throw new ArgumentException($"Unsupported AES Key Wrap algorithm: {algorithm}", nameof(algorithm))
	};

	/// <inheritdoc />
	protected override byte[] Wrap(JsonWebTokenHeader header, byte[] keyEncryptionKey, byte[] keyToEncrypt)
	{
		using var aes = Aes.Create();
		aes.Key = keyEncryptionKey;
		return aes.EncryptKeyWrap(keyToEncrypt);
	}

	/// <inheritdoc />
	protected override byte[]? TryUnwrap(JsonWebTokenHeader header, byte[] keyEncryptionKey, byte[] encryptedKey)
	{
		// The unwrap's integrity register check rejects tampered input and wrong-KEK attempts.
		using var aes = Aes.Create();
		aes.Key = keyEncryptionKey;
		return aes.TryUnwrapKey(encryptedKey, out var decryptedKey) ? decryptedKey : null;
	}
}
