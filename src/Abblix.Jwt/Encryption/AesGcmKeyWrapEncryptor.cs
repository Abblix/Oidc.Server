// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Jwt.Encryption;

/// <summary>
/// AES-GCM Key Wrap encryption implementation for JWE (JSON Web Encryption).
/// Encrypts and decrypts Content Encryption Keys (CEK) using AES in Galois/Counter Mode (GCM).
/// Implements RFC 7518 Section 4.7 (Key Encryption with AES GCM).
/// </summary>
/// <remarks>
/// AES-GCM Key Wrap uses AES-GCM authenticated encryption to wrap (encrypt) a key.
/// It provides both confidentiality and authenticity in a single operation.
/// Supports A128GCMKW, A192GCMKW, and A256GCMKW using 128-bit, 192-bit, and 256-bit keys respectively.
/// Per RFC 7518 Section 4.7.1 a 96-bit random Initialization Vector and the 128-bit authentication tag
/// travel in the JOSE header parameters 'iv' and 'tag' (base64url), and the JWE Encrypted Key holds only
/// the wrapped-CEK ciphertext, so the output interoperates with any conformant JOSE implementation.
/// This is a stateless service that can be registered as a singleton in DI.
/// </remarks>
internal sealed class AesGcmKeyWrapEncryptor(string algorithm) : SizedAesKeyEncryptor(algorithm, KeySizeOf(algorithm))
{
	private static int KeySizeOf(string algorithm) => algorithm switch
	{
		EncryptionAlgorithms.KeyManagement.Aes128Gcmkw => 16,

		EncryptionAlgorithms.KeyManagement.Aes192Gcmkw => 24,

		EncryptionAlgorithms.KeyManagement.Aes256Gcmkw => 32,

		_ => throw new ArgumentException($"Unsupported AES-GCM Key Wrap algorithm: {algorithm}", nameof(algorithm))
	};

	/// <inheritdoc />
	/// <remarks>
	/// Per RFC 7518 Section 4.7 the 96-bit IV and 128-bit authentication tag travel in the JOSE header
	/// parameters 'iv' and 'tag' (base64url), and the returned JWE Encrypted Key holds only the
	/// wrapped-CEK ciphertext, so a standard JOSE recipient can process the token.
	/// </remarks>
	protected override byte[] Wrap(JsonWebTokenHeader header, byte[] keyEncryptionKey, byte[] keyToEncrypt)
		=> AesGcmKeyWrap.Wrap(header, keyEncryptionKey, keyToEncrypt);

	/// <inheritdoc />
	protected override byte[]? TryUnwrap(JsonWebTokenHeader header, byte[] keyEncryptionKey, byte[] encryptedKey)
		=> AesGcmKeyWrap.TryUnwrap(header, keyEncryptionKey, encryptedKey);
}
