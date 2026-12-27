// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using Abblix.Jwt.Encryption;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static Abblix.Jwt.EncryptionAlgorithms;

namespace Abblix.Jwt.UnitTests.Encryption;

/// <summary>
/// AES Key Wrap and AES-GCM Key Wrap work with a key of exactly the size the algorithm names (RFC 7518 sections 4.4
/// and 4.7).
/// </summary>
public class KeyWrapKeySizeTests
{
	private static readonly IServiceProvider ServiceProvider = new ServiceCollection()
		.AddSingleton(TimeProvider.System)
		.AddLogging()
		.AddJsonWebTokens()
		.BuildServiceProvider();

	private static IKeyManagementAlgorithm<OctetJsonWebKey> Resolve(string algorithm)
		=> ServiceProvider.GetRequiredKeyedService<IKeyManagementAlgorithm<OctetJsonWebKey>>(algorithm);

	private static OctetJsonWebKey KeyOf(int size) => new() { KeyValue = CryptoRandom.GetRandomBytes(size) };

	[Theory]
	[InlineData(KeyManagement.Aes128KW, 16)]
	[InlineData(KeyManagement.Aes192KW, 24)]
	[InlineData(KeyManagement.Aes256KW, 32)]
	[InlineData(KeyManagement.Aes128Gcmkw, 16)]
	[InlineData(KeyManagement.Aes192Gcmkw, 24)]
	[InlineData(KeyManagement.Aes256Gcmkw, 32)]
	public void OnlyAKeyOfTheNamedSizeWraps(string algorithm, int namedSize)
	{
		var encryptor = Resolve(algorithm);
		var contentKey = CryptoRandom.GetRandomBytes(32);

		foreach (var size in new[] { 16, 24, 32 })
		{
			var key = KeyOf(size);
			var header = new JsonWebTokenHeader(new JsonObject());
			Assert.Equal(size == namedSize, encryptor.Accepts(key));

			if (size != namedSize)
			{
				Assert.Throws<InvalidOperationException>(() => encryptor.EncryptKey(header, key, contentKey));
				continue;
			}

			var encryptedKey = encryptor.EncryptKey(header, key, contentKey);
			Assert.True(encryptor.TryDecryptKey(header, key, encryptedKey, out var decryptedKey));
			Assert.Equal(contentKey, decryptedKey);
		}
	}

	// A key of another size is a valid AES key too, so only the size check keeps it from opening the value it wrapped.
	[Theory]
	[InlineData(KeyManagement.Aes128KW, 16, KeyManagement.Aes256KW)]
	[InlineData(KeyManagement.Aes256KW, 32, KeyManagement.Aes128KW)]
	[InlineData(KeyManagement.Aes128Gcmkw, 16, KeyManagement.Aes256Gcmkw)]
	[InlineData(KeyManagement.Aes256Gcmkw, 32, KeyManagement.Aes128Gcmkw)]
	public void AKeyOfAnotherSizeOpensNothing(string wrappedWith, int keySize, string openedWith)
	{
		var key = KeyOf(keySize);
		var header = new JsonWebTokenHeader(new JsonObject());
		var encryptedKey = Resolve(wrappedWith).EncryptKey(header, key, CryptoRandom.GetRandomBytes(32));

		Assert.False(Resolve(openedWith).TryDecryptKey(header, key, encryptedKey, out var decryptedKey));
		Assert.Null(decryptedKey);
	}

	// The bytes of such a key stay with its custodian, who carries the algorithm out.
	[Theory]
	[InlineData(KeyManagement.Aes256KW)]
	[InlineData(KeyManagement.Aes256Gcmkw)]
	public void AKeyWithoutItsBytesIsAcceptedButNotUsedLocally(string algorithm)
	{
		var encryptor = Resolve(algorithm);
		var key = new OctetJsonWebKey();
		var header = new JsonWebTokenHeader(new JsonObject());

		Assert.True(encryptor.Accepts(key));
		Assert.Throws<InvalidOperationException>(() => encryptor.EncryptKey(header, key, new byte[32]));
		Assert.False(encryptor.TryDecryptKey(header, key, new byte[40], out _));
	}
}
