// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// MapInboundClaims stays off on Microsoft's handler, so claim names compare as they appear in the token.
public class InteropTests
{
	private const string SubjectId = "1234567890";
	private const string IssuerUri = "https://issuer.example.com";
	private const string AudienceUri = "https://audience.example.com";
	private const string FullName = "John Doe";
	private const string EmailClaim = "email";
	private const string UserEmail = "john@example.com";
	private const string AdminRole = "admin";
	private const string TestUser = "test-user";
	private const string AbblixIssuer = "https://abblix.com";
	private const string TestAudience = "test-audience";
	private const string MicrosoftUser = "microsoft-user";
	private const string MicrosoftIssuer = "https://microsoft.com";
	private const string AbblixApp = "abblix-app";
	private const string ValidationFailed = "Validation failed";

	private static readonly IServiceProvider ServiceProvider = CreateServiceProvider();

	private static IServiceProvider CreateServiceProvider()
	{
		var services = new ServiceCollection();
		services.AddSingleton(TimeProvider.System);
		services.AddLogging();
		// RSA1_5 is deliberately not part of the AddJsonWebTokens defaults - the legacy-interop
		// theories below opt in explicitly
		services.AddRsaPkcs1KeyManagement();
		services.AddJsonWebTokens();
		return services.BuildServiceProvider();
	}

	private readonly JsonWebTokenHandler _microsoftHandler = new()
	{
		MapInboundClaims = false
	};

	[Fact]
	public async Task Create_AbblixUnsignedJwt_MicrosoftValidates_Success()
	{
		var abblixToken = new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = SubjectId,
				Issuer = IssuerUri,
				Audiences = [AudienceUri],
				IssuedAt = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc),
				ExpiresAt = new DateTime(2024, 12, 31, 23, 59, 59, DateTimeKind.Utc),
			},
		};

		abblixToken.Payload.Json["name"] = FullName;
		abblixToken.Payload.Json[EmailClaim] = UserEmail;

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(abblixToken, signingKey: null);

		var microsoftToken = _microsoftHandler.ReadJsonWebToken(jwt);

		Assert.Equal("none", microsoftToken.Alg);
		Assert.Equal("JWT", microsoftToken.Typ);
		Assert.Equal(SubjectId, microsoftToken.Subject);
		Assert.Equal(IssuerUri, microsoftToken.Issuer);
		Assert.Contains(AudienceUri, microsoftToken.Audiences);
		Assert.Equal(FullName, microsoftToken.Claims.First(c => c.Type == "name").Value);
		Assert.Equal(UserEmail, microsoftToken.Claims.First(c => c.Type == EmailClaim).Value);
	}

	[Fact]
	public async Task Create_MicrosoftUnsignedJwt_AbblixValidates_Success()
	{
		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity([
				new System.Security.Claims.Claim("sub", SubjectId),
				new System.Security.Claims.Claim("name", FullName),
				new System.Security.Claims.Claim(EmailClaim, UserEmail)
			]),
			Issuer = IssuerUri,
			Audience = AudienceUri,
			NotBefore = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc),
			Expires = new DateTime(2024, 12, 31, 23, 59, 59, DateTimeKind.Utc),
			SigningCredentials = null
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			ValidateIssuer = _ => Task.FromResult(true),
			ValidateAudience = _ => Task.FromResult(true),
			Options = ValidationOptions.ValidateIssuer | ValidationOptions.ValidateAudience
		});

		Assert.True(result.TryGetSuccess(out var token));
		Assert.Equal(SubjectId, token.Payload.Subject);
		Assert.Equal(IssuerUri, token.Payload.Issuer);
		Assert.Contains(AudienceUri, token.Payload.Audiences);
		Assert.Equal(FullName, token.Payload.Json["name"]?.GetValue<string>());
		Assert.Equal(UserEmail, token.Payload.Json[EmailClaim]?.GetValue<string>());
	}

	[Fact]
	public async Task Create_MicrosoftUnsignedJwt_ComplexClaims_AbblixValidates_Success()
	{
		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity([
				new System.Security.Claims.Claim("sub", "user123"),
				new System.Security.Claims.Claim("roles", AdminRole),
				new System.Security.Claims.Claim("roles", "user"),
				new System.Security.Claims.Claim("age", "30"),
				new System.Security.Claims.Claim("verified", "true")
			]),
			Issuer = IssuerUri,
			SigningCredentials = null
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			ValidateIssuer = _ => Task.FromResult(true),
			Options = ValidationOptions.ValidateIssuer
		});

		Assert.True(result.TryGetSuccess(out var token));
		Assert.Equal("user123", token.Payload.Subject);

		// Microsoft serializes multiple claim values as JSON array
		var roles = token.Payload.Json["roles"];
		Assert.NotNull(roles);
		if (roles is System.Text.Json.Nodes.JsonArray rolesArray)
		{
			Assert.Equal(2, rolesArray.Count);
			Assert.Contains(AdminRole, rolesArray.Select(r => r?.GetValue<string>()));
			Assert.Contains("user", rolesArray.Select(r => r?.GetValue<string>()));
		}
	}

	[Fact]
	public async Task Create_AbblixJwtWithMultipleAudiences_MicrosoftReads_Success()
	{
		var abblixToken = new JsonWebToken
		{
			Payload =
			{
				Subject = TestUser,
				Issuer = AbblixIssuer,
				Audiences = ["aud1", "aud2", "aud3"],
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
			},
		};

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(abblixToken, signingKey: null);

		var microsoftToken = _microsoftHandler.ReadJsonWebToken(jwt);

		var audiences = microsoftToken.Audiences.ToList();
		Assert.Equal(3, audiences.Count);
		Assert.Contains("aud1", audiences);
		Assert.Contains("aud2", audiences);
		Assert.Contains("aud3", audiences);
	}

	public static TheoryData<string, string> RsaSigningAlgorithms => new()
	{
		{ SigningAlgorithms.RS256, SecurityAlgorithms.RsaSha256 },
		{ SigningAlgorithms.RS384, SecurityAlgorithms.RsaSha384 },
		{ SigningAlgorithms.RS512, SecurityAlgorithms.RsaSha512 },
		{ SigningAlgorithms.PS256, SecurityAlgorithms.RsaSsaPssSha256 },
		{ SigningAlgorithms.PS384, SecurityAlgorithms.RsaSsaPssSha384 },
		{ SigningAlgorithms.PS512, SecurityAlgorithms.RsaSsaPssSha512 },
	};

	[Theory]
	[MemberData(nameof(RsaSigningAlgorithms))]
	public async Task Create_AbblixSignedJwt_RsaAlgorithms_MicrosoftValidates_Success(
		string abblixAlgorithm,
		string microsoftAlgorithm)
	{
		var rsaKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, abblixAlgorithm);

		var abblixToken = new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = TestUser,
				Issuer = AbblixIssuer,
				Audiences = [TestAudience],
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
			},
		};

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(abblixToken, rsaKey);

		var microsoftKey = rsaKey.ToSecurityKey();
		var validationParameters = new TokenValidationParameters
		{
			ValidateIssuerSigningKey = true,
			IssuerSigningKey = microsoftKey,
			ValidateIssuer = true,
			ValidIssuer = AbblixIssuer,
			ValidateAudience = true,
			ValidAudience = TestAudience,
			ValidateLifetime = true,
			ClockSkew = TimeSpan.FromMinutes(5),
		};

		var result = await _microsoftHandler.ValidateTokenAsync(jwt, validationParameters);

		Assert.True(result.IsValid, $"Validation failed for {abblixAlgorithm}: {result.Exception?.Message}");
		Assert.NotNull(result.ClaimsIdentity);
		Assert.Equal(TestUser, result.ClaimsIdentity.FindFirst("sub")?.Value);

		var microsoftToken = Assert.IsType<Microsoft.IdentityModel.JsonWebTokens.JsonWebToken>(result.SecurityToken);
		Assert.Equal(microsoftAlgorithm, microsoftToken.Alg);
	}

	[Theory]
	[MemberData(nameof(RsaSigningAlgorithms))]
	public async Task Create_MicrosoftSignedJwt_RsaAlgorithms_AbblixValidates_Success(
		string abblixAlgorithm,
		string microsoftAlgorithm)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, abblixAlgorithm);

		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity([
				new System.Security.Claims.Claim("sub", MicrosoftUser)
			]),
			Issuer = MicrosoftIssuer,
			Audience = AbblixApp,
			Expires = TimeProvider.System.GetUtcNow().UtcDateTime.AddHours(1),
			SigningCredentials = new SigningCredentials(
				signingKey.ToSecurityKey(),
				microsoftAlgorithm),
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			Options = ValidationOptions.ValidateIssuer |
					  ValidationOptions.RequireSignedTokens |
					  ValidationOptions.ValidateIssuerSigningKey,
			ValidateIssuer = iss => Task.FromResult(iss == MicrosoftIssuer),
			ResolveIssuerSigningKeys = _ => new[] { signingKey }.ToAsyncEnumerable(),
		});

		Assert.True(result.TryGetSuccess(out var token),
			result.TryGetFailure(out var error) ? $"Validation failed for {abblixAlgorithm}: {error.Error} - {error.ErrorDescription}" : ValidationFailed);
		Assert.Equal(MicrosoftUser, token.Payload.Subject);
	}

	public static TheoryData<string, string, string> EcSigningAlgorithms => new()
	{
		{ SigningAlgorithms.ES256, SecurityAlgorithms.EcdsaSha256, EllipticCurveTypes.P256 },
		{ SigningAlgorithms.ES384, SecurityAlgorithms.EcdsaSha384, EllipticCurveTypes.P384 },
		{ SigningAlgorithms.ES512, SecurityAlgorithms.EcdsaSha512, EllipticCurveTypes.P521 },
	};

	[Theory]
	[MemberData(nameof(EcSigningAlgorithms))]
	public async Task Create_AbblixSignedJwt_EcAlgorithms_MicrosoftValidates_Success(
		string abblixAlgorithm,
		string microsoftAlgorithm,
		string curve)
	{
		var ecKey = JsonWebKeyFactory.CreateEllipticCurve(curve, abblixAlgorithm);

		var abblixToken = new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = "ec-test-user",
				Issuer = AbblixIssuer,
				Audiences = [TestAudience],
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
			},
		};

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(abblixToken, ecKey);

		var microsoftKey = ecKey.ToSecurityKey();
		var validationParameters = new TokenValidationParameters
		{
			ValidateIssuerSigningKey = true,
			IssuerSigningKey = microsoftKey,
			ValidateIssuer = true,
			ValidIssuer = AbblixIssuer,
			ValidateAudience = true,
			ValidAudience = TestAudience,
			ValidateLifetime = true,
			ClockSkew = TimeSpan.FromMinutes(5),
		};

		var result = await _microsoftHandler.ValidateTokenAsync(jwt, validationParameters);

		Assert.True(result.IsValid, $"Validation failed for {abblixAlgorithm}: {result.Exception?.Message}");
		Assert.NotNull(result.ClaimsIdentity);
		Assert.Equal("ec-test-user", result.ClaimsIdentity.FindFirst("sub")?.Value);

		var microsoftToken = Assert.IsType<Microsoft.IdentityModel.JsonWebTokens.JsonWebToken>(result.SecurityToken);
		Assert.Equal(microsoftAlgorithm, microsoftToken.Alg);
	}

	[Theory]
	[MemberData(nameof(EcSigningAlgorithms))]
	public async Task Create_MicrosoftSignedJwt_EcAlgorithms_AbblixValidates_Success(
		string abblixAlgorithm,
		string microsoftAlgorithm,
		string curve)
	{
		var signingKey = JsonWebKeyFactory.CreateEllipticCurve(curve, abblixAlgorithm);

		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity([
				new System.Security.Claims.Claim("sub", "microsoft-ec-user")
			]),
			Issuer = MicrosoftIssuer,
			Audience = AbblixApp,
			Expires = TimeProvider.System.GetUtcNow().UtcDateTime.AddHours(1),
			SigningCredentials = new SigningCredentials(
				signingKey.ToSecurityKey(),
				microsoftAlgorithm),
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			Options = ValidationOptions.ValidateIssuer |
					  ValidationOptions.RequireSignedTokens |
					  ValidationOptions.ValidateIssuerSigningKey,
			ValidateIssuer = iss => Task.FromResult(iss == MicrosoftIssuer),
			ResolveIssuerSigningKeys = _ => new[] { signingKey }.ToAsyncEnumerable(),
		});

		Assert.True(result.TryGetSuccess(out var token),
			result.TryGetFailure(out var error) ? $"Validation failed for {abblixAlgorithm}: {error.Error} - {error.ErrorDescription}" : ValidationFailed);
		Assert.Equal("microsoft-ec-user", token.Payload.Subject);
	}

	public static TheoryData<string, string> HmacSigningAlgorithms => new()
	{
		{ SigningAlgorithms.HS256, SecurityAlgorithms.HmacSha256 },
		{ SigningAlgorithms.HS384, SecurityAlgorithms.HmacSha384 },
		{ SigningAlgorithms.HS512, SecurityAlgorithms.HmacSha512 },
	};

	[Theory]
	[MemberData(nameof(HmacSigningAlgorithms))]
	public async Task Create_AbblixSignedJwt_HmacAlgorithms_MicrosoftValidates_Success(
		string abblixAlgorithm,
		string microsoftAlgorithm)
	{
		var hmacKey = JsonWebKeyFactory.CreateHmac(abblixAlgorithm);

		var abblixToken = new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = "hmac-test-user",
				Issuer = AbblixIssuer,
				Audiences = [TestAudience],
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
			},
		};

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(abblixToken, hmacKey);

		var microsoftKey = hmacKey.ToSecurityKey();
		var validationParameters = new TokenValidationParameters
		{
			ValidateIssuerSigningKey = true,
			IssuerSigningKey = microsoftKey,
			ValidateIssuer = true,
			ValidIssuer = AbblixIssuer,
			ValidateAudience = true,
			ValidAudience = TestAudience,
			ValidateLifetime = true,
			ClockSkew = TimeSpan.FromMinutes(5),
		};

		var result = await _microsoftHandler.ValidateTokenAsync(jwt, validationParameters);

		Assert.True(result.IsValid, $"Validation failed for {abblixAlgorithm}: {result.Exception?.Message}");
		Assert.NotNull(result.ClaimsIdentity);
		Assert.Equal("hmac-test-user", result.ClaimsIdentity.FindFirst("sub")?.Value);

		var microsoftToken = Assert.IsType<Microsoft.IdentityModel.JsonWebTokens.JsonWebToken>(result.SecurityToken);
		Assert.Equal(microsoftAlgorithm, microsoftToken.Alg);
	}

	[Theory]
	[MemberData(nameof(HmacSigningAlgorithms))]
	public async Task Create_MicrosoftSignedJwt_HmacAlgorithms_AbblixValidates_Success(
		string abblixAlgorithm,
		string microsoftAlgorithm)
	{
		var signingKey = JsonWebKeyFactory.CreateHmac(abblixAlgorithm);

		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity([
				new System.Security.Claims.Claim("sub", "microsoft-hmac-user")
			]),
			Issuer = MicrosoftIssuer,
			Audience = AbblixApp,
			Expires = TimeProvider.System.GetUtcNow().UtcDateTime.AddHours(1),
			SigningCredentials = new SigningCredentials(
				signingKey.ToSecurityKey(),
				microsoftAlgorithm),
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			Options = ValidationOptions.ValidateIssuer |
					  ValidationOptions.RequireSignedTokens |
					  ValidationOptions.ValidateIssuerSigningKey,
			ValidateIssuer = iss => Task.FromResult(iss == MicrosoftIssuer),
			ResolveIssuerSigningKeys = _ => new[] { signingKey }.ToAsyncEnumerable(),
		});

		Assert.True(result.TryGetSuccess(out var token),
			result.TryGetFailure(out var error) ? $"Validation failed for {abblixAlgorithm}: {error.Error} - {error.ErrorDescription}" : ValidationFailed);
		Assert.Equal("microsoft-hmac-user", token.Payload.Subject);
	}

	public static TheoryData<string, string, string, string> JweEncryptionAlgorithms => new()
	{
		{ EncryptionAlgorithms.KeyManagement.RsaOaep, SecurityAlgorithms.RsaOAEP,
		  EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, SecurityAlgorithms.Aes128CbcHmacSha256 },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep, SecurityAlgorithms.RsaOAEP,
		  EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384, SecurityAlgorithms.Aes192CbcHmacSha384 },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep, SecurityAlgorithms.RsaOAEP,
		  EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, SecurityAlgorithms.Aes256CbcHmacSha512 },

		// RSA1_5 stays for backward compatibility; the Bleichenbacher oracle is closed by the random-CEK
		// mitigation of RFC 7516 section 11.5.
		{ EncryptionAlgorithms.KeyManagement.Rsa1_5, SecurityAlgorithms.RsaPKCS1,
		  EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, SecurityAlgorithms.Aes128CbcHmacSha256 },
		{ EncryptionAlgorithms.KeyManagement.Rsa1_5, SecurityAlgorithms.RsaPKCS1,
		  EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384, SecurityAlgorithms.Aes192CbcHmacSha384 },
		{ EncryptionAlgorithms.KeyManagement.Rsa1_5, SecurityAlgorithms.RsaPKCS1,
		  EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, SecurityAlgorithms.Aes256CbcHmacSha512 },

		// RSA-OAEP-256 is omitted: SecurityAlgorithms.RsaOaepKeyWrap is SHA-1 based, and no constant fits.
	};

	public static TheoryData<string, string> AbblixOnlyEncryptionAlgorithms => new()
	{
		// RSA-OAEP-256 with all AES-CBC-HMAC variants (Abblix supports, Microsoft doesn't have proper constant)
		{ EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256 },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.ContentEncryption.Aes192CbcHmacSha384 },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512 },

		// RSA-OAEP with AES-GCM content encryption (Abblix supports, Microsoft doesn't support GCM with RSA key wrap)
		{ EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.ContentEncryption.Aes128Gcm },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.ContentEncryption.Aes192Gcm },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.ContentEncryption.Aes256Gcm },

		// RSA-OAEP-256 with AES-GCM content encryption (Abblix supports, Microsoft doesn't support)
		{ EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.ContentEncryption.Aes128Gcm },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.ContentEncryption.Aes192Gcm },
		{ EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.ContentEncryption.Aes256Gcm },

		// RSA1_5 with AES-GCM content encryption (Abblix supports, Microsoft doesn't support GCM with RSA key wrap)
		{ EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.ContentEncryption.Aes128Gcm },
		{ EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.ContentEncryption.Aes192Gcm },
		{ EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.ContentEncryption.Aes256Gcm },
	};

	[Theory]
	[MemberData(nameof(JweEncryptionAlgorithms))]
	public async Task Create_AbblixEncryptedJwt_AllAlgorithms_MicrosoftDecrypts_Success(
		string abblixKeyEncAlg,
		string microsoftKeyEncAlg,
		string abblixContentEncAlg,
		string microsoftContentEncAlg)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
		var encryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, abblixKeyEncAlg);

		var abblixToken = new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = TestUser,
				Issuer = AbblixIssuer,
				Audiences = [TestAudience],
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
			},
		};

		abblixToken.Payload.Json["name"] = FullName;
		abblixToken.Payload.Json["role"] = AdminRole;

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(
			abblixToken,
			signingKey,
			encryptionKey,
			keyEncryptionAlgorithm: abblixKeyEncAlg,
			contentEncryptionAlgorithm: abblixContentEncAlg);

		var microsoftEncKey = new EncryptingCredentials(
			encryptionKey.ToSecurityKey(),
			microsoftKeyEncAlg,
			microsoftContentEncAlg);

		var microsoftSignKey = signingKey.ToSecurityKey();

		var validationParameters = new TokenValidationParameters
		{
			ValidateIssuerSigningKey = true,
			IssuerSigningKey = microsoftSignKey,
			ValidateIssuer = true,
			ValidIssuer = AbblixIssuer,
			ValidateAudience = true,
			ValidAudience = TestAudience,
			ValidateLifetime = true,
			TokenDecryptionKey = microsoftEncKey.Key,
		};

		var result = await _microsoftHandler.ValidateTokenAsync(jwt, validationParameters);

		Assert.True(result.IsValid,
			$"Validation failed for {abblixKeyEncAlg}/{abblixContentEncAlg}: {result.Exception?.Message}");
		Assert.NotNull(result.ClaimsIdentity);
		Assert.Equal(TestUser, result.ClaimsIdentity.FindFirst("sub")?.Value);
		Assert.Equal(FullName, result.ClaimsIdentity.FindFirst("name")?.Value);
		Assert.Equal(AdminRole, result.ClaimsIdentity.FindFirst("role")?.Value);
	}

	[Theory]
	[MemberData(nameof(JweEncryptionAlgorithms))]
	public async Task Create_MicrosoftEncryptedJwt_AllAlgorithms_AbblixDecrypts_Success(
		string abblixKeyEncAlg,
		string microsoftKeyEncAlg,
		string abblixContentEncAlg,
		string microsoftContentEncAlg)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
		var encryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, abblixKeyEncAlg);

		var claims = new[]
		{
			new System.Security.Claims.Claim("sub", MicrosoftUser),
			new System.Security.Claims.Claim("name", "Jane Smith"),
			new System.Security.Claims.Claim(EmailClaim, "jane@example.com"),
		};

		var descriptor = new SecurityTokenDescriptor
		{
			Subject = new System.Security.Claims.ClaimsIdentity(claims),
			Issuer = "https://microsoft.example.com",
			Audience = AbblixApp,
			Expires = TimeProvider.System.GetUtcNow().UtcDateTime.AddHours(1),
			SigningCredentials = new SigningCredentials(
				signingKey.ToSecurityKey(),
				SecurityAlgorithms.RsaSha256),
			EncryptingCredentials = new EncryptingCredentials(
				encryptionKey.ToSecurityKey(),
				microsoftKeyEncAlg,
				microsoftContentEncAlg),
		};

		var jwt = _microsoftHandler.CreateToken(descriptor);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var validationResult = await validator.ValidateAsync(
			jwt,
			new ValidationParameters
			{
				TokenTypes = TokenTypePolicy.CheckedByCaller,
				Options = ValidationOptions.ValidateIssuer |
						  ValidationOptions.ValidateAudience |
						  ValidationOptions.RequireSignedTokens |
						  ValidationOptions.ValidateIssuerSigningKey,

				ValidateIssuer = iss => Task.FromResult(iss == "https://microsoft.example.com"),
				ValidateAudience = aud => Task.FromResult(aud.Contains(AbblixApp)),
				ResolveIssuerSigningKeys = _ => new[] { signingKey }.ToAsyncEnumerable(),
				ResolveTokenDecryptionKeys = _ => new[] { encryptionKey }.ToAsyncEnumerable(),
			});

		Assert.True(validationResult.TryGetSuccess(out var token),
			validationResult.TryGetFailure(out var error)
				? $"Validation failed for {abblixKeyEncAlg}/{abblixContentEncAlg}: {error.Error} - {error.ErrorDescription}"
				: ValidationFailed);
		Assert.Equal(MicrosoftUser, token.Payload.Subject);
		Assert.Equal("Jane Smith", token.Payload.Json["name"]?.GetValue<string>());
		Assert.Equal("jane@example.com", token.Payload.Json[EmailClaim]?.GetValue<string>());
	}

	[Theory]
	[MemberData(nameof(AbblixOnlyEncryptionAlgorithms))]
	public async Task Create_AbblixEncryptedJwt_RsaOaep256AndAesGcm_AbblixDecrypts_Success(
		string keyEncAlg,
		string contentEncAlg)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
		var encryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, keyEncAlg);

		var abblixToken = new JsonWebToken
		{
			Header = { Type = "JWT" },
			Payload =
			{
				Subject = TestUser,
				Issuer = AbblixIssuer,
				Audiences = [TestAudience],
				ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
			},
		};

		abblixToken.Payload.Json["name"] = FullName;
		abblixToken.Payload.Json["role"] = AdminRole;

		var creator = ServiceProvider.GetRequiredService<IJsonWebTokenCreator>();
		var jwt = await creator.IssueAsync(
			abblixToken,
			signingKey,
			encryptionKey,
			keyEncryptionAlgorithm: keyEncAlg,
			contentEncryptionAlgorithm: contentEncAlg);

		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();
		var result = await validator.ValidateAsync(jwt, new ValidationParameters
		{
			TokenTypes = TokenTypePolicy.CheckedByCaller,
			Options = ValidationOptions.ValidateIssuer |
					  ValidationOptions.ValidateAudience |
					  ValidationOptions.RequireSignedTokens |
					  ValidationOptions.ValidateIssuerSigningKey,
			ValidateIssuer = iss => Task.FromResult(iss == AbblixIssuer),
			ValidateAudience = aud => Task.FromResult(aud.Contains(TestAudience)),
			ResolveIssuerSigningKeys = _ => new[] { signingKey }.ToAsyncEnumerable(),
			ResolveTokenDecryptionKeys = _ => new[] { encryptionKey }.ToAsyncEnumerable(),
		});

		Assert.True(result.TryGetSuccess(out var token),
			result.TryGetFailure(out var error)
				? $"Validation failed for {keyEncAlg}/{contentEncAlg}: {error.Error} - {error.ErrorDescription}"
				: ValidationFailed);
		Assert.Equal(TestUser, token.Payload.Subject);
		Assert.Equal(FullName, token.Payload.Json["name"]?.GetValue<string>());
		Assert.Equal(AdminRole, token.Payload.Json["role"]?.GetValue<string>());
	}
}
