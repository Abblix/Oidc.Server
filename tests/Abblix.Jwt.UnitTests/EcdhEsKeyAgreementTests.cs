// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt.Encryption;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class EcdhEsKeyAgreementTests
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

	// Bob's static key from RFC 7518 Appendix C, private part included.
	private static EllipticCurveJsonWebKey CreateAppendixCRecipientKey() => new()
	{
		KeyId = "bob",
		Curve = EllipticCurveTypes.P256,
		X = Base64Url.DecodeFromChars("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ"),
		Y = Base64Url.DecodeFromChars("e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck"),
		PrivateKey = Base64Url.DecodeFromChars("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw"),
	};

	// The JWE header of RFC 7518 Appendix C: Alice's ephemeral key, apu "Alice", apv "Bob".
	private static JsonWebTokenHeader CreateAppendixCHeader() => new(new JsonObject
	{
		[JwtClaimTypes.Algorithm] = EncryptionAlgorithms.KeyManagement.EcdhEs,
		[JwtClaimTypes.EncryptionAlgorithm] = EncryptionAlgorithms.ContentEncryption.Aes128Gcm,
		[JwtClaimTypes.AgreementPartyUInfo] = "QWxpY2U",
		[JwtClaimTypes.AgreementPartyVInfo] = "Qm9i",
		[JwtClaimTypes.EphemeralPublicKey] = new JsonObject
		{
			[JsonWebKeyPropertyNames.KeyType] = JsonWebKeyTypes.EllipticCurve,
			[JsonWebKeyPropertyNames.Curve] = EllipticCurveTypes.P256,
			[JsonWebKeyPropertyNames.EllipticCurveX] = "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
			[JsonWebKeyPropertyNames.EllipticCurveY] = "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps",
		},
	});

	// The RFC 7518 Appendix C worked example pins the whole Concat KDF against the CEK it lists.
	[Fact]
	public void TryDecryptKey_Rfc7518AppendixC_DerivesExpectedCek()
	{
		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		var succeeded = encryptor.TryDecryptKey(
			CreateAppendixCHeader(), CreateAppendixCRecipientKey(), [], out var contentEncryptionKey);

		Assert.True(succeeded);
		Assert.Equal("VqqN6vgjbSBcIijNcacQGg", Base64Url.EncodeToString(contentEncryptionKey));
	}

	// RFC 7518 section 4.6: in Direct Key Agreement the JWE Encrypted Key is the empty octet sequence.
	[Fact]
	public void TryDecryptKey_DirectModeWithNonEmptyEncryptedKey_Fails()
	{
		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		var succeeded = encryptor.TryDecryptKey(
			CreateAppendixCHeader(), CreateAppendixCRecipientKey(), CryptoRandom.GetRandomBytes(16), out var contentEncryptionKey);

		Assert.False(succeeded);
		Assert.Null(contentEncryptionKey);
	}

	// apu and epk come from the token, so a malformed one is a refusal, answered like any key that does
	// not open (RFC 7516 section 11.5).
	[Theory]
	[InlineData(ExternalKeyDecryptorTests.MalformedAgreementPartyUInfo)]
	[InlineData(ExternalKeyDecryptorTests.MalformedEphemeralKey)]
	public void TryDecryptKey_AMalformedHeader_Fails(string malformed)
	{
		var header = CreateAppendixCHeader();
		ExternalKeyDecryptorTests.Malform(header, malformed);

		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		Assert.False(encryptor.TryDecryptKey(header, CreateAppendixCRecipientKey(), [], out _));
	}

	// RFC 7518 section 4.6.2: apu and apv must differ when both are present.
	[Fact]
	public void TryDecryptKey_EqualApuAndApv_Fails()
	{
		var header = CreateAppendixCHeader();
		header.AgreementPartyUInfo = "QWxpY2U";
		header.AgreementPartyVInfo = "QWxpY2U";

		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		Assert.False(encryptor.TryDecryptKey(header, CreateAppendixCRecipientKey(), [], out _));
	}

	[Fact]
	public void TryDecryptKey_MissingEphemeralKey_Fails()
	{
		var header = CreateAppendixCHeader();
		header.Json.Remove(JwtClaimTypes.EphemeralPublicKey);

		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		Assert.False(encryptor.TryDecryptKey(header, CreateAppendixCRecipientKey(), [], out _));
	}

	// A different curve is the invalid-curve attack shape, refused before any computation.
	[Fact]
	public void TryDecryptKey_EphemeralKeyOnDifferentCurve_Fails()
	{
		var foreignCurveKey = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P384, SigningAlgorithms.ES384);

		var header = CreateAppendixCHeader();
		header.SetEphemeralPublicKey(foreignCurveKey.Sanitize(includePrivateKeys: false));

		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		Assert.False(encryptor.TryDecryptKey(header, CreateAppendixCRecipientKey(), [], out _));
	}

	// Accepting a point off the curve would open the invalid-curve attack on the static private key.
	[Fact]
	public void TryDecryptKey_TamperedEphemeralCoordinates_Fails()
	{
		var header = CreateAppendixCHeader();
		var epk = (JsonObject)header.Json[JwtClaimTypes.EphemeralPublicKey]!;
		var x = Base64Url.DecodeFromChars(epk[JsonWebKeyPropertyNames.EllipticCurveX]!.GetValue<string>());
		x[0] ^= 0x01;
		epk[JsonWebKeyPropertyNames.EllipticCurveX] = Base64Url.EncodeToString(x);

		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		Assert.False(encryptor.TryDecryptKey(header, CreateAppendixCRecipientKey(), [], out _));
	}

	[Fact]
	public void GenerateContentEncryptionKey_DirectMode_PublishesEpkAndDerivesRecoverableCek()
	{
		var recipientKey = CreateAppendixCRecipientKey();
		var header = new JsonWebTokenHeader(new JsonObject())
		{
			Algorithm = EncryptionAlgorithms.KeyManagement.EcdhEs,
			EncryptionAlgorithm = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
		};

		var encryptor = new EcdhEsKeyEncryptor(EncryptionAlgorithms.KeyManagement.EcdhEs, ServiceProvider);

		var contentEncryptionKey = encryptor.GenerateContentEncryptionKey(header, recipientKey, 32);
		var encryptedKey = encryptor.EncryptKey(header, recipientKey, contentEncryptionKey);

		Assert.Empty(encryptedKey);
		Assert.True(header.TryReadEphemeralPublicKey(out var epk));
		var ephemeralKey = Assert.IsType<EllipticCurveJsonWebKey>(epk);
		Assert.Equal(recipientKey.Curve, ephemeralKey.Curve);
		Assert.True(ephemeralKey.HasPublicKey);
		Assert.False(ephemeralKey.HasPrivateKey);
		// The wire form a recipient reads: the ephemeral key's own public members and nothing else
		Assert.Equal(
			["crv", "kty", "x", "y"],
			((JsonObject)header.Json[JwtClaimTypes.EphemeralPublicKey]!).Select(member => member.Key).Order());

		Assert.True(encryptor.TryDecryptKey(header, recipientKey, encryptedKey, out var rederivedKey));
		Assert.Equal(contentEncryptionKey, rederivedKey);
	}

	// The 384 and 512-bit CBC-HMAC CEKs drive more than one Concat KDF round.
	[Theory]
	[InlineData(EllipticCurveTypes.P256, EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256)]
	[InlineData(EllipticCurveTypes.P256, EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384)]
	[InlineData(EllipticCurveTypes.P256, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EllipticCurveTypes.P256, EncryptionAlgorithms.ContentEncryption.Aes128Gcm)]
	[InlineData(EllipticCurveTypes.P256, EncryptionAlgorithms.ContentEncryption.Aes192Gcm)]
	[InlineData(EllipticCurveTypes.P256, EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	[InlineData(EllipticCurveTypes.P384, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EllipticCurveTypes.P384, EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	[InlineData(EllipticCurveTypes.P521, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EllipticCurveTypes.P521, EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	public async Task EcdhEsDirect_JweRoundTrip_Success(string curve, string contentEncryption)
	{
		await TestEcdhEsRoundTrip(EncryptionAlgorithms.KeyManagement.EcdhEs, curve, contentEncryption, emptyEncryptedKey: true);
	}

	[Theory]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW, EncryptionAlgorithms.ContentEncryption.Aes128Gcm)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW, EncryptionAlgorithms.ContentEncryption.Aes192Gcm)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW, EncryptionAlgorithms.ContentEncryption.Aes256Gcm)]
	[InlineData(EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)]
	public async Task EcdhEsWithKeyWrap_JweRoundTrip_Success(string keyManagementAlgorithm, string contentEncryption)
	{
		await TestEcdhEsRoundTrip(keyManagementAlgorithm, EllipticCurveTypes.P256, contentEncryption, emptyEncryptedKey: false);
	}

	[Fact]
	public async Task EcdhEs_WrongDecryptionKey_DecryptionFails()
	{
		var recipientKey = JsonWebKeyFactory.CreateEllipticCurve(
			EllipticCurveTypes.P256, EncryptionAlgorithms.KeyManagement.EcdhEs);

		// Named by the same kid, so the wrong key reaches the key agreement rather than being passed over
		var wrongKey = JsonWebKeyFactory.CreateEllipticCurve(
			EllipticCurveTypes.P256, EncryptionAlgorithms.KeyManagement.EcdhEs) with { KeyId = recipientKey.KeyId };
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwe = await creator.IssueAsync(
			CreateTestToken(),
			signingKey,
			recipientKey,
			EncryptionAlgorithms.KeyManagement.EcdhEs,
			EncryptionAlgorithms.ContentEncryption.Aes256Gcm);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwe, CreateValidationParameters(wrongKey, signingKey));

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(JwtError.InvalidToken, error.Error);
	}

	private static async Task TestEcdhEsRoundTrip(
		string keyManagementAlgorithm,
		string curve,
		string contentEncryption,
		bool emptyEncryptedKey)
	{
		// The recipient key declares the key management algorithm it opens (RFC 8725 section 3.1).
		var recipientKey = JsonWebKeyFactory.CreateEllipticCurve(curve, keyManagementAlgorithm);
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
		var token = CreateTestToken();

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwe = await creator.IssueAsync(token, signingKey, recipientKey, keyManagementAlgorithm, contentEncryption);

		// RFC 7518 section 4.6: the encrypted key is empty exactly in direct mode.
		var parts = jwe.Split('.');
		Assert.Equal(5, parts.Length);
		Assert.Equal(emptyEncryptedKey, parts[1].Length == 0);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwe, CreateValidationParameters(recipientKey, signingKey));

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

	private static ValidationParameters CreateValidationParameters(JsonWebKey decryptionKey, JsonWebKey signingKey) => new()
	{
		TokenTypes = TokenTypePolicy.CheckedByCaller,
		ValidateAudience = aud => Task.FromResult(aud.Contains("test-audience")),
		ValidateIssuer = iss => Task.FromResult(iss == "test-issuer"),
		ResolveTokenDecryptionKeys = _ => decryptionKey.ToAsync(),
		ResolveIssuerSigningKeys = _ => signingKey.ToAsync(),
	};
}
