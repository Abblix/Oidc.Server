// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using Abblix.Jwt.Encryption;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests.Encryption;

public class HostKeyManagementAlgorithmTests
{
	private const string HostAlgorithm = "X-HOST-RSA-OAEP-256";

	private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

	private static IServiceProvider CreateServiceProvider()
	{
		var services = new ServiceCollection();
		services.AddSingleton(TimeProvider.System);
		services.AddLogging();
		services.AddJsonWebTokens();
		services.AddRsaPkcs1KeyManagement();
		services.AddPbes2KeyManagement();
		services.AddKeyedSingleton<IKeyManagementAlgorithm<RsaJsonWebKey>>(
			HostAlgorithm,
			(serviceProvider, _) => new Renamed(
				serviceProvider.GetRequiredKeyedService<IKeyManagementAlgorithm<RsaJsonWebKey>>(
					EncryptionAlgorithms.KeyManagement.RsaOaep256)));
		return services.BuildServiceProvider();
	}

	private sealed class Renamed(IKeyManagementAlgorithm<RsaJsonWebKey> inner) : IKeyManagementAlgorithm<RsaJsonWebKey>
	{
		public string Algorithm => HostAlgorithm;

		public byte[] EncryptKey(JsonWebTokenHeader header, RsaJsonWebKey encryptionKey, byte[] keyToEncrypt)
			=> inner.EncryptKey(header, encryptionKey, keyToEncrypt);

		public bool TryDecryptKey(
			JsonWebTokenHeader header,
			RsaJsonWebKey decryptingKey,
			byte[] encryptedKey,
			[NotNullWhen(true)] out byte[]? decryptedKey)
			=> inner.TryDecryptKey(header, decryptingKey, encryptedKey, out decryptedKey);
	}

	// RFC 7517 section 4.4 makes alg optional, and a key imported from a certificate never has one.
	[Theory]
	[InlineData(null)]
	[InlineData(HostAlgorithm)]
	public async Task AJweUnderTheHostsAlgorithm_OpensWithAnRsaKey(string? declaredAlgorithm)
	{
		var keyMaterial = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.None },
			Payload = { Issuer = "test-issuer", Subject = "user-1" },
		};
		var jwe = await ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().EncryptClaimsAsync(
			token,
			keyMaterial with { Algorithm = null },
			HostAlgorithm,
			EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256);

		var plaintext = await ServiceProvider.GetRequiredService<IJsonWebTokenEncryptor>().DecryptAsync(
			jwe.Split('.'),
			(keyMaterial with { Algorithm = declaredAlgorithm }).ToAsync(),
			TestContext.Current.CancellationToken);

		Assert.True(plaintext.TryGetSuccess(out _));
	}

	// RFC 8725 section 3.1: a key has exactly one algorithm, so one declaring another never performs this one.
	[Fact]
	public void TheHostsAlgorithm_IsPerformedByTheKeyTypeItIsRegisteredFor()
	{
		var algorithms = ServiceProvider.GetRequiredService<EncryptionAlgorithmsProvider>();
		var rsa = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption) with { Algorithm = null };

		Assert.Contains(HostAlgorithm, algorithms.KeyManagementAlgorithms);
		Assert.True(algorithms.CanEncrypt(rsa, HostAlgorithm));
		Assert.True(algorithms.CanEncrypt(rsa with { Algorithm = HostAlgorithm }, HostAlgorithm));
		Assert.False(algorithms.CanEncrypt(rsa with { Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 }, HostAlgorithm));
		Assert.False(algorithms.CanEncrypt(
			JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256) with { Algorithm = null },
			HostAlgorithm));
		Assert.False(algorithms.CanEncrypt(JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS256) with { Algorithm = null }, HostAlgorithm));
	}

	// Key types follow the algorithm table of RFC 7518 section 4.1.
	[Theory]
	[InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, JsonWebKeyTypes.Rsa)]
	[InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, JsonWebKeyTypes.Rsa)]
	[InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, JsonWebKeyTypes.Rsa)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEs, JsonWebKeyTypes.EllipticCurve)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW, JsonWebKeyTypes.EllipticCurve)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW, JsonWebKeyTypes.EllipticCurve)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW, JsonWebKeyTypes.EllipticCurve)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes192KW, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes256KW, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes128Gcmkw, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes192Gcmkw, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes256Gcmkw, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Dir, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha384Aes192KW, JsonWebKeyTypes.Octet)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha512Aes256KW, JsonWebKeyTypes.Octet)]
	public void ABuiltInAlgorithm_IsPerformedByItsKeyTypeAlone(string algorithm, string keyType)
	{
		var algorithms = ServiceProvider.GetRequiredService<EncryptionAlgorithmsProvider>();
		JsonWebKey[] keys =
		[
			JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption) with { Algorithm = null },
			JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256) with { Algorithm = null },
			new OctetJsonWebKey { KeyValue = CryptoRandom.GetRandomBytes(KeySizeFor(algorithm)) },
		];

		Assert.Equal(
			[keyType],
			keys.Where(key => algorithms.CanEncrypt(key, algorithm)).Select(key => key.KeyType));
	}

	// RFC 7518 sections 4.4 and 4.7 fix the key size, so a wrong-sized key is passed over at selection.
	[Theory]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes128KW, 32)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes256KW, 16)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Aes128Gcmkw, 24)]
	public void ASymmetricKeyOfAnotherSize_IsNotChosenForAesKeyWrap(string algorithm, int keySize)
	{
		var algorithms = ServiceProvider.GetRequiredService<EncryptionAlgorithmsProvider>();

		Assert.False(algorithms.CanEncrypt(new OctetJsonWebKey { KeyValue = CryptoRandom.GetRandomBytes(keySize) }, algorithm));
	}

	// A custodian holds the bytes, so the server cannot judge their size and the key stays eligible.
	[Fact]
	public void ASymmetricKeyACustodianHolds_IsChosenForAesKeyWrap()
	{
		var algorithms = ServiceProvider.GetRequiredService<EncryptionAlgorithmsProvider>();

		Assert.True(algorithms.CanEncrypt(new OctetJsonWebKey { KeyId = "held" }, EncryptionAlgorithms.KeyManagement.Aes128KW));
	}

	// 256 bits where the size comes from the content encryption or password, or no symmetric key applies.
	private static int KeySizeFor(string algorithm) => algorithm switch
	{
		EncryptionAlgorithms.KeyManagement.Aes128KW or EncryptionAlgorithms.KeyManagement.Aes128Gcmkw => 16,
		EncryptionAlgorithms.KeyManagement.Aes192KW or EncryptionAlgorithms.KeyManagement.Aes192Gcmkw => 24,
		EncryptionAlgorithms.KeyManagement.Aes256KW
			or EncryptionAlgorithms.KeyManagement.Aes256Gcmkw
			or EncryptionAlgorithms.KeyManagement.Dir
			or EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW
			or EncryptionAlgorithms.KeyManagement.Pbes2HmacSha384Aes192KW
			or EncryptionAlgorithms.KeyManagement.Pbes2HmacSha512Aes256KW
			or EncryptionAlgorithms.KeyManagement.RsaOaep
			or EncryptionAlgorithms.KeyManagement.RsaOaep256
			or EncryptionAlgorithms.KeyManagement.Rsa1_5
			or EncryptionAlgorithms.KeyManagement.EcdhEs
			or EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW
			or EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW
			or EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW => 32,
		_ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "No key size is chosen for this algorithm"),
	};
}
