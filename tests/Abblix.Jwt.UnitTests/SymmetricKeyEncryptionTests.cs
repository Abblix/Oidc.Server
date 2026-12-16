// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Abblix.Jwt.Encryption;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class SymmetricKeyEncryptionTests
{
	private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

	private static IServiceProvider CreateServiceProvider()
	{
		var services = new ServiceCollection();
		services.AddSingleton(TimeProvider.System);
		services.AddLogging();
		services.AddJsonWebTokens();
		return services.BuildServiceProvider();
	}

	[Theory]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128Gcm)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192Gcm)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	public async Task A128GCMKW_EncryptDecrypt_AllContentEncryptionAlgorithms_Success(string contentEncryption)
	{
		var encryptionKey = new OctetJsonWebKey
		{
			KeyId = "test-key-128",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes128Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(16),
		};

		await TestSymmetricEncryption(
			EncryptionAlgorithms.KeyManagement.Aes128Gcmkw,
			contentEncryption,
			encryptionKey);
	}

	[Theory]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128Gcm)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192Gcm)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	public async Task A192GCMKW_EncryptDecrypt_AllContentEncryptionAlgorithms_Success(string contentEncryption)
	{
		var encryptionKey = new OctetJsonWebKey
		{
			KeyId = "test-key-192",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes192Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(24),
		};

		await TestSymmetricEncryption(
			EncryptionAlgorithms.KeyManagement.Aes192Gcmkw,
			contentEncryption,
			encryptionKey);
	}

	[Theory]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128Gcm)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192Gcm)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	public async Task A256GCMKW_EncryptDecrypt_AllContentEncryptionAlgorithms_Success(string contentEncryption)
	{
		var encryptionKey = new OctetJsonWebKey
		{
			KeyId = "test-key-256",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};

		await TestSymmetricEncryption(
			EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			contentEncryption,
			encryptionKey);
	}

	[Theory]
	// 256 bits (128 AES + 128 HMAC)
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, 32)]
	// 384 bits (192 AES + 192 HMAC)
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384, 48)]
	// 512 bits (256 AES + 256 HMAC)
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, 64)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes128Gcm, 16)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes192Gcm, 24)]
	[InlineData(EncryptionAlgorithms.ContentEncryption.Aes256Gcm, 32)]
	public async Task DirectEncryption_EncryptDecrypt_AllContentEncryptionAlgorithms_Success(
		string contentEncryption,
		int keySize)
	{
		// Per RFC 7518 Section 4.5: "the symmetric key value MUST be the same as the CEK"
		var sharedKey = new OctetJsonWebKey
		{
			KeyId = "shared-key",
			Algorithm = EncryptionAlgorithms.KeyManagement.Dir,
			KeyValue = CryptoRandom.GetRandomBytes(keySize),
		};

		await TestSymmetricEncryption(
			EncryptionAlgorithms.KeyManagement.Dir,
			contentEncryption,
			sharedKey);
	}

	// RFC 7518 section 4.7: A128GCMKW takes exactly a 128-bit key.
	[Fact]
	public async Task A128GCMKW_WrongKeySize_ThrowsException()
	{
		var wrongSizeKey = new OctetJsonWebKey
		{
			KeyId = "wrong-size",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes128Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};

		await Assert.ThrowsAsync<InvalidOperationException>(() =>
			TestSymmetricEncryption(
				EncryptionAlgorithms.KeyManagement.Aes128Gcmkw,
				EncryptionAlgorithms.ContentEncryption.Aes128Gcm,
				wrongSizeKey));
	}

	// RFC 7518 section 4.7: A256GCMKW takes exactly a 256-bit key.
	[Fact]
	public async Task A256GCMKW_WrongKeySize_ThrowsException()
	{
		var wrongSizeKey = new OctetJsonWebKey
		{
			KeyId = "wrong-size",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(16),
		};

		await Assert.ThrowsAsync<InvalidOperationException>(() =>
			TestSymmetricEncryption(
				EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
				EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
				wrongSizeKey));
	}

	// RFC 7518 section 4.5 makes the shared key the CEK, so the dir encryptor itself refuses a wrong size.
	[Fact]
	public async Task DirectEncryption_WrongKeySize_ThrowsException()
	{
		var wrongSizeKey = new OctetJsonWebKey
		{
			KeyId = "wrong-size",
			Algorithm = EncryptionAlgorithms.KeyManagement.Dir,
			KeyValue = CryptoRandom.GetRandomBytes(16),
		};

		await Assert.ThrowsAsync<InvalidOperationException>(() =>
			TestSymmetricEncryption(
				EncryptionAlgorithms.KeyManagement.Dir,
				EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
				wrongSizeKey));
	}

	// RFC 7518 section 4.7.1.1: "a new random 96-bit Initialization Vector MUST be generated".
	[Fact]
	public async Task AesGcmKeyWrap_MultipleEncryptions_ProducesDifferentCiphertext()
	{
		var encryptionKey = new OctetJsonWebKey
		{
			KeyId = "test-key",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};

		var signingKey = JsonWebKeyFactory.CreateRsa(JsonWebKeyUseNames.Sig);
		var token = CreateTestToken();

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();

		var jwe1 = await creator.IssueAsync(
			token,
			signingKey,
			encryptionKey,
			EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			EncryptionAlgorithms.ContentEncryption.Aes256Gcm);

		var jwe2 = await creator.IssueAsync(
			token,
			signingKey,
			encryptionKey,
			EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			EncryptionAlgorithms.ContentEncryption.Aes256Gcm);

		Assert.NotEqual(jwe1, jwe2);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var parameters = CreateValidationParameters(encryptionKey, signingKey);

		var result1 = await validator.ValidateAsync(jwe1, parameters);
		var result2 = await validator.ValidateAsync(jwe2, parameters);

		Assert.True(result1.TryGetSuccess(out var jwt1));
		Assert.True(result2.TryGetSuccess(out var jwt2));

		Assert.Equal(jwt1.Payload.JwtId, jwt2.Payload.JwtId);
	}

	// RFC 7518 section 4.5: "The JWE Encrypted Key value is the empty octet sequence."
	[Fact]
	public async Task DirectEncryption_EncryptedKeyField_IsEmpty()
	{
		var sharedKey = new OctetJsonWebKey
		{
			KeyId = "shared-key",
			Algorithm = EncryptionAlgorithms.KeyManagement.Dir,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};

		var signingKey = JsonWebKeyFactory.CreateRsa(JsonWebKeyUseNames.Sig);
		var token = CreateTestToken();

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();

		var jwe = await creator.IssueAsync(
			token,
			signingKey,
			sharedKey,
			EncryptionAlgorithms.KeyManagement.Dir,
			EncryptionAlgorithms.ContentEncryption.Aes256Gcm);

		var parts = jwe.Split('.');
		Assert.Equal(5, parts.Length);
		Assert.Empty(parts[1]);
	}

	[Fact]
	public async Task AesGcmKeyWrap_WrongDecryptionKey_DecryptionFails()
	{
		var encryptionKey = new OctetJsonWebKey
		{
			KeyId = "key-1",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};

		var signingKey = JsonWebKeyFactory.CreateRsa(JsonWebKeyUseNames.Sig);
		var token = CreateTestToken();

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwe = await creator.IssueAsync(
			token,
			signingKey,
			encryptionKey,
			EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			EncryptionAlgorithms.ContentEncryption.Aes256Gcm);

		var wrongKey = new OctetJsonWebKey
		{
			KeyId = "key-2",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var parameters = CreateValidationParameters(wrongKey, signingKey);

		var result = await validator.ValidateAsync(jwe, parameters);

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(JwtError.InvalidToken, error.Error);
		// The error message could be either "Failed to decrypt JWE" or "No decryption keys found"
		// depending on whether the wrong key matches by KeyId
		Assert.True(
			error.ErrorDescription.Contains("Failed to decrypt JWE") ||
			error.ErrorDescription.Contains("No decryption keys found"),
			$"Expected decryption failure message, but got: {error.ErrorDescription}");
	}

	private static async Task TestSymmetricEncryption(
		string keyManagementAlgorithm,
		string contentEncryption,
		OctetJsonWebKey encryptionKey)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(JsonWebKeyUseNames.Sig);
		var token = CreateTestToken();

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwe = await creator.IssueAsync(token, signingKey, encryptionKey, keyManagementAlgorithm, contentEncryption);

		Assert.NotNull(jwe);
		Assert.NotEmpty(jwe);

		var parts = jwe.Split('.');
		Assert.Equal(5, parts.Length);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var parameters = CreateValidationParameters(encryptionKey, signingKey);

		var validationResult = await validator.ValidateAsync(jwe, parameters);

		Assert.True(validationResult.TryGetSuccess(out var result));
		Assert.NotNull(result);

		Assert.Equal(token.Payload.JwtId, result.Payload.JwtId);
		Assert.Equal(token.Payload.Issuer, result.Payload.Issuer);
		Assert.Equal(token.Payload.Audiences, result.Payload.Audiences);
		Assert.Equal("test-value", result.Payload.Json["test-claim"]?.GetValue<string>());
	}

	private static JsonWebToken CreateTestToken()
	{
		var issuedAt = TimeProvider.System.GetUtcNow();

		return new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.RS256 },
			Payload =
			{
				JwtId = Guid.NewGuid().ToString("N"),
				IssuedAt = issuedAt,
				NotBefore = issuedAt,
				ExpiresAt = issuedAt + TimeSpan.FromMinutes(10),
				Issuer = "test-issuer",
				Audiences = ["test-audience"],
				["test-claim"] = "test-value",
			},
		};
	}

	private static ValidationParameters CreateValidationParameters(
		OctetJsonWebKey encryptionKey,
		JsonWebKey signingKey)
	{
		return new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			ValidateAudience = aud => Task.FromResult(aud.Contains("test-audience")),
			ValidateIssuer = iss => Task.FromResult(iss == "test-issuer"),
			ResolveTokenDecryptionKeys = _ => encryptionKey.ToAsync(),
			ResolveIssuerSigningKeys = _ => signingKey.ToAsync(),
		};
	}
	// RFC 7518 section 4.7.1: the IV and tag go in the 'iv' and 'tag' header parameters, and the Encrypted Key
	// carries the wrapped CEK alone.
	[Fact]
	public void AesGcmKeyWrap_EncryptKey_EmitsRfc7518HeaderIvAndTag()
	{
		var keyEncryptionKey = new OctetJsonWebKey
		{
			KeyId = "kek",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = CryptoRandom.GetRandomBytes(32),
		};
		var contentEncryptionKey = CryptoRandom.GetRandomBytes(32);

		var encryptor = new AesGcmKeyWrapEncryptor(EncryptionAlgorithms.KeyManagement.Aes256Gcmkw);
		var header = new JsonWebTokenHeader(new JsonObject());

		var encryptedKey = encryptor.EncryptKey(header, keyEncryptionKey, contentEncryptionKey);

		Assert.Equal(contentEncryptionKey.Length, encryptedKey.Length);

		// IV and tag live in the header, base64url-encoded, 96 and 128 bits respectively.
		var ivParam = header.Json["iv"]?.GetValue<string>();
		var tagParam = header.Json["tag"]?.GetValue<string>();
		Assert.NotNull(ivParam);
		Assert.NotNull(tagParam);
		Assert.Equal(12, Base64Url.DecodeFromChars(ivParam).Length);
		Assert.Equal(16, Base64Url.DecodeFromChars(tagParam).Length);

		Assert.True(encryptor.TryDecryptKey(header, keyEncryptionKey, encryptedKey, out var recoveredKey));
		Assert.Equal(contentEncryptionKey, recoveredKey);
	}

	// RFC 7518 section 4.7.1: a wrap another library makes, with iv and tag in the header, must decrypt.
	[Fact]
	public void AesGcmKeyWrap_DecryptKey_ReadsRfc7518HeaderIvAndTag()
	{
		var keyValue = CryptoRandom.GetRandomBytes(32);
		var keyEncryptionKey = new OctetJsonWebKey
		{
			KeyId = "kek",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = keyValue,
		};
		var contentEncryptionKey = CryptoRandom.GetRandomBytes(32);

		var iv = CryptoRandom.GetRandomBytes(12);
		var ciphertext = new byte[contentEncryptionKey.Length];
		var tag = new byte[16];
		using (var aesGcm = new AesGcm(keyValue, tag.Length))
			aesGcm.Encrypt(iv, contentEncryptionKey, ciphertext, tag);

		var header = new JsonWebTokenHeader(new JsonObject
		{
			["iv"] = Base64Url.EncodeToString(iv),
			["tag"] = Base64Url.EncodeToString(tag),
		});

		var encryptor = new AesGcmKeyWrapEncryptor(EncryptionAlgorithms.KeyManagement.Aes256Gcmkw);

		Assert.True(encryptor.TryDecryptKey(header, keyEncryptionKey, ciphertext, out var recoveredKey));
		Assert.Equal(contentEncryptionKey, recoveredKey);
	}

	// The platform's AES-GCM answers a tag of another length with an argument fault, not a cryptographic one,
	// so without the size check a shortened tag would escape as a fault instead of not opening.
	[Theory]
	[InlineData(12, 8)]
	[InlineData(8, 16)]
	public void AesGcmKeyWrap_DecryptKey_RefusesAnIvOrTagOfTheWrongSize(int ivSize, int tagSize)
	{
		var keyValue = CryptoRandom.GetRandomBytes(32);
		var keyEncryptionKey = new OctetJsonWebKey
		{
			KeyId = "kek",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes256Gcmkw,
			KeyValue = keyValue,
		};

		var header = new JsonWebTokenHeader(new JsonObject
		{
			[JwtClaimTypes.KeyWrapInitializationVector] = Base64Url.EncodeToString(CryptoRandom.GetRandomBytes(ivSize)),
			[JwtClaimTypes.KeyWrapAuthenticationTag] = Base64Url.EncodeToString(CryptoRandom.GetRandomBytes(tagSize)),
		});

		var encryptor = new AesGcmKeyWrapEncryptor(EncryptionAlgorithms.KeyManagement.Aes256Gcmkw);

		Assert.False(encryptor.TryDecryptKey(header, keyEncryptionKey, CryptoRandom.GetRandomBytes(32), out _));
	}

	// A shorter key is a valid AES key too: without the size check a 128-bit key would open A256GCMKW tokens.
	[Fact]
	public void AesGcmKeyWrap_DecryptKey_RefusesAKeyOfAnotherSize()
	{
		var keyValue = CryptoRandom.GetRandomBytes(16);
		var keyEncryptionKey = new OctetJsonWebKey
		{
			KeyId = "kek",
			Algorithm = EncryptionAlgorithms.KeyManagement.Aes128Gcmkw,
			KeyValue = keyValue,
		};
		var contentEncryptionKey = CryptoRandom.GetRandomBytes(32);
		var header = new JsonWebTokenHeader(new JsonObject());
		var encryptedKey = new AesGcmKeyWrapEncryptor(EncryptionAlgorithms.KeyManagement.Aes128Gcmkw)
			.EncryptKey(header, keyEncryptionKey, contentEncryptionKey);

		var encryptor = new AesGcmKeyWrapEncryptor(EncryptionAlgorithms.KeyManagement.Aes256Gcmkw);

		Assert.False(encryptor.TryDecryptKey(header, keyEncryptionKey, encryptedKey, out _));
	}
}
