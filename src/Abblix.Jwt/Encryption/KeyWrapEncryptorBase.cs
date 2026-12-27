// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;

namespace Abblix.Jwt.Encryption;

/// <summary>
/// The base of the AES Key Wrap and AES-GCM Key Wrap encryptors: checks that the Key Encryption Key is of exactly the
/// size the algorithm names, and leaves the wrapping itself to the derived class.
/// </summary>
/// <param name="algorithm">The JWE key-management algorithm identifier.</param>
/// <param name="keySize">The size of the Key Encryption Key the algorithm names, in bytes.</param>
internal abstract class KeyWrapEncryptorBase(string algorithm, int keySize) : IKeyManagementAlgorithm<OctetJsonWebKey>
{
	/// <inheritdoc />
	public string Algorithm => algorithm;

	/// <inheritdoc />
	/// <remarks>RFC 7518 sections 4.4 and 4.7: the key is of exactly the size the algorithm names. A key whose bytes a
	/// custodian holds carries none here, and the custodian carries the algorithm out with them.</remarks>
	public bool Accepts(OctetJsonWebKey key) => key.KeyValue is not { } keyValue || keyValue.Length == keySize;

	/// <inheritdoc />
	public byte[] EncryptKey(JsonWebTokenHeader header, OctetJsonWebKey keyEncryptionKey, byte[] keyToEncrypt)
	{
		if (keyEncryptionKey.KeyValue == null)
			throw new InvalidOperationException("Key Encryption Key (KEK) value is null");

		if (keyEncryptionKey.KeyValue.Length != keySize)
		{
			throw new InvalidOperationException(
				$"Key Encryption Key (KEK) size must be {keySize} bytes for {algorithm}. " +
				$"Actual size: {keyEncryptionKey.KeyValue.Length} bytes.");
		}

		return Wrap(header, keyEncryptionKey.KeyValue, keyToEncrypt);
	}

	/// <inheritdoc />
	public bool TryDecryptKey(
		JsonWebTokenHeader header,
		OctetJsonWebKey keyEncryptionKey,
		byte[] encryptedKey,
		[NotNullWhen(true)] out byte[]? decryptedKey)
	{
		decryptedKey = keyEncryptionKey.KeyValue is { } keyValue && keyValue.Length == keySize
			? TryUnwrap(header, keyValue, encryptedKey)
			: null;

		return decryptedKey != null;
	}

	/// <summary>Wraps the CEK under a key already known to be of the right size.</summary>
	/// <param name="header">The JWE header, which takes the parameters the algorithm adds.</param>
	/// <param name="keyEncryptionKey">The bytes of the Key Encryption Key.</param>
	/// <param name="keyToEncrypt">The CEK to wrap.</param>
	/// <returns>The JWE Encrypted Key.</returns>
	protected abstract byte[] Wrap(JsonWebTokenHeader header, byte[] keyEncryptionKey, byte[] keyToEncrypt);

	/// <summary>Unwraps the CEK with a key already known to be of the right size.</summary>
	/// <param name="header">The JWE header carrying the parameters the algorithm added.</param>
	/// <param name="keyEncryptionKey">The bytes of the Key Encryption Key.</param>
	/// <param name="encryptedKey">The JWE Encrypted Key.</param>
	/// <returns>The CEK, or null when the Encrypted Key does not open under this key.</returns>
	protected abstract byte[]? TryUnwrap(JsonWebTokenHeader header, byte[] keyEncryptionKey, byte[] encryptedKey);
}
