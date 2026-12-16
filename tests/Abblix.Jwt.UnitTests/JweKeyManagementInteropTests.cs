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
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// Microsoft's stack limits the matrix: AES-CBC-HMAC content encryption only, ECDH-ES only with key wrap.
public class JweKeyManagementInteropTests
{
	private const string Issuer = "https://issuer.example.com";
	private const string Audience = "https://audience.example.com";
	private const string SubjectId = "interop-user";
	private const string ValidationFailed = "Validation failed";

	private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

	private static IServiceProvider CreateServiceProvider()
	{
		var services = new ServiceCollection();
		services.AddSingleton(TimeProvider.System);
		services.AddLogging();
		services.AddJsonWebTokens();
		return services.BuildServiceProvider();
	}

	private readonly JsonWebTokenHandler _microsoftHandler = new()
	{
		MapInboundClaims = false
	};

	public static TheoryData<string, string, int, string, string> SymmetricKeyWrapAlgorithms => new()
	{
		// Every AES Key Wrap size with each AES-CBC-HMAC content encryption both stacks implement
		{ EncryptionAlgorithms.KeyManagement.Aes128KW, SecurityAlgorithms.Aes128KW, 16,
		  EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, SecurityAlgorithms.Aes128CbcHmacSha256 },
		{ EncryptionAlgorithms.KeyManagement.Aes128KW, SecurityAlgorithms.Aes128KW, 16,
		  EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, SecurityAlgorithms.Aes256CbcHmacSha512 },
		{ EncryptionAlgorithms.KeyManagement.Aes192KW, SecurityAlgorithms.Aes192KW, 24,
		  EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384, SecurityAlgorithms.Aes192CbcHmacSha384 },
		{ EncryptionAlgorithms.KeyManagement.Aes256KW, SecurityAlgorithms.Aes256KW, 32,
		  EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, SecurityAlgorithms.Aes128CbcHmacSha256 },
		{ EncryptionAlgorithms.KeyManagement.Aes256KW, SecurityAlgorithms.Aes256KW, 32,
		  EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, SecurityAlgorithms.Aes256CbcHmacSha512 },
	};

	[Theory]
	[MemberData(nameof(SymmetricKeyWrapAlgorithms))]
	public async Task Create_AbblixAesKeyWrapJwt_MicrosoftDecrypts_Success(
		string abblixKeyEncAlg,
		string microsoftKeyEncAlg,
		int keyEncryptionKeySize,
		string abblixContentEncAlg,
		string microsoftContentEncAlg)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
		var keyEncryptionKey = CreateKeyEncryptionKey(abblixKeyEncAlg, keyEncryptionKeySize);

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(
			CreateAbblixToken(), signingKey, keyEncryptionKey, abblixKeyEncAlg, abblixContentEncAlg);

		var result = await _microsoftHandler.ValidateTokenAsync(jwt, new TokenValidationParameters
		{
			ValidateIssuerSigningKey = true,
			IssuerSigningKey = signingKey.ToSecurityKey(),
			ValidIssuer = Issuer,
			ValidAudience = Audience,
			TokenDecryptionKey = new EncryptingCredentials(
				keyEncryptionKey.ToSecurityKey(), microsoftKeyEncAlg, microsoftContentEncAlg).Key,
		});

		Assert.True(result.IsValid,
			$"Validation failed for {abblixKeyEncAlg}/{abblixContentEncAlg}: {result.Exception?.Message}");
		Assert.Equal(SubjectId, result.ClaimsIdentity.FindFirst("sub")?.Value);
	}

	[Theory]
	[MemberData(nameof(SymmetricKeyWrapAlgorithms))]
	public async Task Create_MicrosoftAesKeyWrapJwt_AbblixDecrypts_Success(
		string abblixKeyEncAlg,
		string microsoftKeyEncAlg,
		int keyEncryptionKeySize,
		string abblixContentEncAlg,
		string microsoftContentEncAlg)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
		var keyEncryptionKey = CreateKeyEncryptionKey(abblixKeyEncAlg, keyEncryptionKeySize);

		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity([
				new System.Security.Claims.Claim("sub", SubjectId),
			]),
			Issuer = Issuer,
			Audience = Audience,
			Expires = TimeProvider.System.GetUtcNow().UtcDateTime.AddHours(1),
			SigningCredentials = new SigningCredentials(signingKey.ToSecurityKey(), SecurityAlgorithms.RsaSha256),
			EncryptingCredentials = new EncryptingCredentials(
				keyEncryptionKey.ToSecurityKey(), microsoftKeyEncAlg, microsoftContentEncAlg),
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var result = await ValidateWithAbblix(jwt, signingKey, keyEncryptionKey);

		Assert.True(result.TryGetSuccess(out var token),
			result.TryGetFailure(out var error)
				? $"Validation failed for {abblixKeyEncAlg}/{abblixContentEncAlg}: {error.Error} - {error.ErrorDescription}"
				: ValidationFailed);
		Assert.Equal(SubjectId, token.Payload.Subject);
	}

	// Microsoft's encrypt path ties the CEK size to the wrap size (A128KW takes a 256-bit CEK), which pins
	// each ECDH-ES wrap to its same-strength AES-CBC-HMAC.
	public static TheoryData<string, string, int, int> EcdhEsKeyWrapAlgorithms => new()
	{
		{ EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW, EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, 16, 32 },
		{ EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW, EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384, 24, 48 },
		{ EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, 32, 64 },
	};

	// Checked against Microsoft's primitives: its handler writes 'epk' only under the process-wide switch
	// UseRfcDefinitionOfEpkAndKid, which breaks its RSA and AES-KW JWE writer.

	[Theory]
	[MemberData(nameof(EcdhEsKeyWrapAlgorithms))]
	public void Create_AbblixEcdhEsWrappedKey_MicrosoftPrimitivesUnwrap_Success(
		string keyEncAlg,
		string contentEncAlg,
		int keyEncryptionKeySize,
		int contentEncryptionKeySize)
	{
		var recipientKey = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);
		var header = new JsonWebTokenHeader(new JsonObject())
		{
			Algorithm = keyEncAlg,
			EncryptionAlgorithm = contentEncAlg,
			AgreementPartyUInfo = "QWxpY2U",
			AgreementPartyVInfo = "Qm9i",
		};

		var encryptor = new EcdhEsKeyEncryptor(keyEncAlg, ServiceProvider);
		var contentEncryptionKey = encryptor.GenerateContentEncryptionKey(header, recipientKey, contentEncryptionKeySize);
		var encryptedKey = encryptor.EncryptKey(header, recipientKey, contentEncryptionKey);

		var ephemeralPublicKey = new Microsoft.IdentityModel.Tokens.JsonWebKey(
			header.Json[JwtClaimTypes.EphemeralPublicKey]!.ToJsonString());
		var exchangeProvider = new EcdhKeyExchangeProvider(
			(ECDsaSecurityKey)recipientKey.ToSecurityKey(), ephemeralPublicKey, keyEncAlg, contentEncAlg);
		var kdf = exchangeProvider.GenerateKdf(header.AgreementPartyUInfo, header.AgreementPartyVInfo);

		Assert.Equal(keyEncryptionKeySize, ((SymmetricSecurityKey)kdf).Key.Length);

		var keyWrapProvider = kdf.CryptoProviderFactory.CreateKeyWrapProviderForUnwrap(
			kdf, ToKeyWrapAlgorithm(keyEncAlg));
		var unwrappedKey = keyWrapProvider.UnwrapKey(encryptedKey);

		Assert.Equal(contentEncryptionKey, unwrappedKey);
	}

	[Theory]
	[MemberData(nameof(EcdhEsKeyWrapAlgorithms))]
	public void Create_MicrosoftEcdhEsWrappedKey_AbblixDecrypts_Success(
		string keyEncAlg,
		string contentEncAlg,
		int keyEncryptionKeySize,
		int contentEncryptionKeySize)
	{
		// The sender key plays the ephemeral role, its public part sent as 'epk', as Microsoft's RFC mode does.
		var recipientKey = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);
		var senderKey = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);

		var recipientPublicKey = Microsoft.IdentityModel.Tokens.JsonWebKeyConverter.ConvertFromECDsaSecurityKey(
			(ECDsaSecurityKey)((EllipticCurveJsonWebKey)recipientKey.Sanitize(includePrivateKeys: false)).ToSecurityKey());
		var exchangeProvider = new EcdhKeyExchangeProvider(
			(ECDsaSecurityKey)senderKey.ToSecurityKey(), recipientPublicKey, keyEncAlg, contentEncAlg);
		var kdf = exchangeProvider.GenerateKdf("QWxpY2U", "Qm9i");

		Assert.Equal(keyEncryptionKeySize, ((SymmetricSecurityKey)kdf).Key.Length);

		var contentEncryptionKey = CryptoRandom.GetRandomBytes(contentEncryptionKeySize);
		var keyWrapProvider = kdf.CryptoProviderFactory.CreateKeyWrapProvider(
			kdf, ToKeyWrapAlgorithm(keyEncAlg));
		var encryptedKey = keyWrapProvider.WrapKey(contentEncryptionKey);

		var header = new JsonWebTokenHeader(new JsonObject())
		{
			Algorithm = keyEncAlg,
			EncryptionAlgorithm = contentEncAlg,
			AgreementPartyUInfo = "QWxpY2U",
			AgreementPartyVInfo = "Qm9i",
		};
		header.SetEphemeralPublicKey(senderKey.Sanitize(includePrivateKeys: false));

		var encryptor = new EcdhEsKeyEncryptor(keyEncAlg, ServiceProvider);
		var succeeded = encryptor.TryDecryptKey(header, recipientKey, encryptedKey, out var unwrappedKey);

		Assert.True(succeeded, $"Abblix failed to unwrap the Microsoft-wrapped CEK for {keyEncAlg}/{contentEncAlg}");
		Assert.Equal(contentEncryptionKey, unwrappedKey);
	}

	// RFC 7518 section 4.6: the agreed key wraps the CEK with the matching A*KW.
	private static string ToKeyWrapAlgorithm(string keyEncAlg) => keyEncAlg switch
	{
		EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW => SecurityAlgorithms.Aes128KW,
		EncryptionAlgorithms.KeyManagement.EcdhEsAes192KW => SecurityAlgorithms.Aes192KW,
		_ => SecurityAlgorithms.Aes256KW,
	};

	private static OctetJsonWebKey CreateKeyEncryptionKey(string algorithm, int size) => new()
	{
		KeyId = $"interop-kek-{size * 8}",
		Algorithm = algorithm,
		KeyValue = CryptoRandom.GetRandomBytes(size),
	};

	private static JsonWebToken CreateAbblixToken()
	{
		var issuedAt = TimeProvider.System.GetUtcNow();

		return new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = SubjectId,
				Issuer = Issuer,
				Audiences = [Audience],
				IssuedAt = issuedAt,
				ExpiresAt = issuedAt + TimeSpan.FromHours(1),
			},
		};
	}

	private static async Task<Result<JsonWebToken, JwtValidationError>> ValidateWithAbblix(
		string jwt,
		JsonWebKey signingKey,
		JsonWebKey decryptionKey)
	{
		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		return await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			Options = ValidationOptions.ValidateIssuer |
			          ValidationOptions.ValidateAudience |
			          ValidationOptions.RequireSignedTokens |
			          ValidationOptions.ValidateIssuerSigningKey,
			ValidateIssuer = iss => Task.FromResult(iss == Issuer),
			ValidateAudience = aud => Task.FromResult(aud.Contains(Audience)),
			ResolveIssuerSigningKeys = _ => signingKey.ToAsync(),
			ResolveTokenDecryptionKeys = _ => decryptionKey.ToAsync(),
		});
	}
}
