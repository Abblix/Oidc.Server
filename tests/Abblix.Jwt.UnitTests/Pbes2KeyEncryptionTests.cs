// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt.Encryption;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class Pbes2KeyEncryptionTests
{
	private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

	private static IServiceProvider CreateServiceProvider()
	{
		var services = new ServiceCollection();
		services.AddSingleton(TimeProvider.System);
		services.AddLogging();
		// PBES2 is deliberately not part of the AddJsonWebTokens defaults - a host opts in explicitly
		services.AddPbes2KeyManagement();
		services.AddJsonWebTokens();
		return services.BuildServiceProvider();
	}

	// The passphrase of RFC 7517 Appendix C.2, carried as an octet key.
	private static OctetJsonWebKey CreateAppendixCPasswordKey() => new()
	{
		KeyId = "pbes2-password",
		KeyValue = Encoding.UTF8.GetBytes("Thus from my lips, by yours, my sin is purged."),
	};

	// The protected header of RFC 7517 Appendix C.3.
	private static JsonWebTokenHeader CreateAppendixCHeader() => new(new JsonObject
	{
		[JwtClaimTypes.Algorithm] = EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW,
		[JwtClaimTypes.Pbes2SaltInput] = "2WCTcJZ1Rvd_CJuJripQ1w",
		[JwtClaimTypes.Pbes2IterationCount] = 4096,
		[JwtClaimTypes.EncryptionAlgorithm] = EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
		[JwtClaimTypes.ContentType] = "jwk+json",
	});

	// The Content Encryption Key of RFC 7517 Appendix C.4.
	private static readonly byte[] AppendixCContentEncryptionKey =
	[
		111, 27, 25, 52, 66, 29, 20, 78, 92, 176, 56, 240, 65, 208, 82, 112,
		161, 131, 36, 55, 202, 236, 185, 172, 129, 23, 153, 194, 195, 48, 253, 182,
	];

	// The JWE Encrypted Key of RFC 7517 Appendix C.5.
	private const string AppendixCEncryptedKey = "TrqXOwuNUfDV9VPTNbyGvEJ9JMjefAVn-TR1uIxR9p6hsRQh9Tk7BA";

	// RFC 7517 Appendix C worked example: pins the PBKDF2 salt (UTF8(alg) || 0x00 || p2s), PRF and unwrap.
	[Fact]
	public void TryDecryptKey_Rfc7517AppendixC_RecoversExpectedCek()
	{
		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		var succeeded = encryptor.TryDecryptKey(
			CreateAppendixCHeader(),
			CreateAppendixCPasswordKey(),
			Base64Url.DecodeFromChars(AppendixCEncryptedKey),
			out var contentEncryptionKey);

		Assert.True(succeeded);
		Assert.Equal(AppendixCContentEncryptionKey, contentEncryptionKey);
	}

	[Fact]
	public void TryDecryptKey_WrongPassword_Fails()
	{
		var wrongPassword = new OctetJsonWebKey
		{
			KeyId = "wrong",
			KeyValue = Encoding.UTF8.GetBytes("Deny thy father and refuse thy name."),
		};

		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		Assert.False(encryptor.TryDecryptKey(
			CreateAppendixCHeader(), wrongPassword, Base64Url.DecodeFromChars(AppendixCEncryptedKey), out _));
	}

	[Fact]
	public void TryDecryptKey_TamperedEncryptedKey_Fails()
	{
		var encryptedKey = Base64Url.DecodeFromChars(AppendixCEncryptedKey);
		encryptedKey[0] ^= 0x01;

		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		Assert.False(encryptor.TryDecryptKey(
			CreateAppendixCHeader(), CreateAppendixCPasswordKey(), encryptedKey, out _));
	}

	// p2c is attacker-controlled: a huge count buys unbounded PBKDF2 work (CVE-2022-36083 class), and a count
	// below the RFC 7518 section 4.8.1.2 recommendation is a downgrade.
	[Theory]
	// Above the DoS cap
	[InlineData(10_001)]
	[InlineData(int.MaxValue)]
	// Below the spec minimum
	[InlineData(999)]
	[InlineData(0)]
	[InlineData(-1)]
	public void TryDecryptKey_IterationCountOutOfBounds_Fails(int iterationCount)
	{
		var header = CreateAppendixCHeader();
		header.Pbes2IterationCount = iterationCount;

		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		Assert.False(encryptor.TryDecryptKey(
			header, CreateAppendixCPasswordKey(), Base64Url.DecodeFromChars(AppendixCEncryptedKey), out _));
	}

	// RFC 7518 section 4.8.1.1: the p2s salt input is at least 8 octets.
	[Fact]
	public void TryDecryptKey_SaltInputTooShort_Fails()
	{
		var header = CreateAppendixCHeader();
		header.Pbes2SaltInput = Base64Url.EncodeToString(CryptoRandom.GetRandomBytes(7));

		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		Assert.False(encryptor.TryDecryptKey(
			header, CreateAppendixCPasswordKey(), Base64Url.DecodeFromChars(AppendixCEncryptedKey), out _));
	}

	[Theory]
	[InlineData(JwtClaimTypes.Pbes2SaltInput)]
	[InlineData(JwtClaimTypes.Pbes2IterationCount)]
	public void TryDecryptKey_MissingPbes2HeaderParameter_Fails(string missingParameter)
	{
		var header = CreateAppendixCHeader();
		header.Json.Remove(missingParameter);

		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		Assert.False(encryptor.TryDecryptKey(
			header, CreateAppendixCPasswordKey(), Base64Url.DecodeFromChars(AppendixCEncryptedKey), out _));
	}

	[Fact]
	public void EncryptKey_EmitsSaltAndIterationCountHeaders_AndRoundTrips()
	{
		var passwordKey = CreateAppendixCPasswordKey();
		var header = new JsonWebTokenHeader(new JsonObject())
		{
			Algorithm = EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW,
			EncryptionAlgorithm = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
		};
		var contentEncryptionKey = CryptoRandom.GetRandomBytes(32);

		var encryptor = new Pbes2KeyEncryptor(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW);

		var encryptedKey = encryptor.EncryptKey(header, passwordKey, contentEncryptionKey);

		Assert.NotNull(header.Pbes2SaltInput);
		Assert.True(Base64Url.DecodeFromChars(header.Pbes2SaltInput).Length >= 8);

		// The outbound default must pass this library's own inbound bounds - and stay under the
		// post-advisory inbound caps of the wider JOSE ecosystem, so produced tokens decrypt anywhere.
		Assert.NotNull(header.Pbes2IterationCount);
		Assert.InRange(header.Pbes2IterationCount.Value, 1000, 10_000);

		Assert.True(encryptor.TryDecryptKey(header, passwordKey, encryptedKey, out var recoveredKey));
		Assert.Equal(contentEncryptionKey, recoveredKey);
	}

	[Theory]
	[InlineData(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha256Aes128KW, EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha384Aes192KW, EncryptionAlgorithms.ContentEncryption.Aes192Gcm)]
	[InlineData(EncryptionAlgorithms.KeyManagement.Pbes2HmacSha512Aes256KW, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	public async Task Pbes2_JweRoundTrip_Success(string keyManagementAlgorithm, string contentEncryption)
	{
		var passwordKey = CreateAppendixCPasswordKey();
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
		var token = CreateTestToken();

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwe = await creator.IssueAsync(token, signingKey, passwordKey, keyManagementAlgorithm, contentEncryption);

		var parts = jwe.Split('.');
		Assert.Equal(5, parts.Length);
		Assert.NotEmpty(parts[1]);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwe, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			ValidateAudience = aud => Task.FromResult(aud.Contains("test-audience")),
			ValidateIssuer = iss => Task.FromResult(iss == "test-issuer"),
			ResolveTokenDecryptionKeys = _ => passwordKey.ToAsync(),
			ResolveIssuerSigningKeys = _ => signingKey.ToAsync(),
		});

		Assert.True(result.TryGetSuccess(out var decrypted));
		Assert.Equal(token.Payload.JwtId, decrypted.Payload.JwtId);
		Assert.Equal("test-value", decrypted.Payload.Json["test-claim"]?.GetValue<string>());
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
}
