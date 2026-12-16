// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7519 section 3 and Appendix A.1: a JWE's plaintext may be the claims set itself. Only a nested JWT
// carries cty JWT (section 5.2), and section 7.2 step 8 reads the plaintext as a JWT only then.
public class EncryptedClaimsSetTests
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

	private static readonly JsonWebKey EncryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);

	private static Task<string> IssueUnsignedAsync()
	{
		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.None },
			Payload = { Issuer = "test-issuer", Audiences = ["test-audience"], Subject = "user-1" },
		};
		return ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().EncryptClaimsAsync(
			token,
			EncryptionKey,
			EncryptionAlgorithms.KeyManagement.RsaOaep256,
			EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256);
	}

	private static ValidationParameters Parameters(ValidationOptions options) => new()
	{
		TokenTypes = TokenTypePolicy.CheckedByCaller,
		Options = options,
		ResolveTokenDecryptionKeys = _ => EncryptionKey.ToAsync(),
	};

	[Fact]
	public async Task AnUnsignedEncryptedToken_EncryptsTheClaimsSet()
	{
		var jwe = await IssueUnsignedAsync();

		var header = JsonNode.Parse(Base64Url.DecodeFromChars(jwe.Split('.')[0]))!.AsObject();
		Assert.False(header.ContainsKey(JwtClaimTypes.ContentType));

		var plaintext = await ServiceProvider.GetRequiredService<IJsonWebTokenEncryptor>()
			.DecryptAsync(jwe.Split('.'), EncryptionKey.ToAsync(), TestContext.Current.CancellationToken);
		Assert.True(plaintext.TryGetSuccess(out var bytes));
		var claims = JsonNode.Parse(bytes)!.AsObject();
		Assert.Equal("user-1", claims[JwtClaimTypes.Subject]!.GetValue<string>());
	}

	// OpenID Connect Core 1.0 section 2 has an encrypted ID token be a nested JWT, so that stays the default;
	// the claims-set form is asked for by name.
	[Fact]
	public async Task ATokenWithNoSigningKey_StaysANestedJwt()
	{
		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.None },
			Payload = { Issuer = "test-issuer", Subject = "user-1" },
		};
		var jwe = await ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, null, EncryptionKey);

		var header = JsonNode.Parse(Base64Url.DecodeFromChars(jwe.Split('.')[0]))!.AsObject();
		Assert.Equal(JsonWebTokenTypes.Jwt, header[JwtClaimTypes.ContentType]?.GetValue<string>());
	}

	// A claims set reads as algorithm none, so a caller refusing unsigned tokens refuses it too.
	[Fact]
	public async Task AnUnsignedEncryptedToken_ReadsAsSignedWithNone()
	{
		var jwe = await IssueUnsignedAsync();
		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();

		var opened = await validator.ValidateAsync(jwe, Parameters(default));
		Assert.True(opened.TryGetSuccess(out var token));
		Assert.Equal(SigningAlgorithms.None, token.Header.Algorithm);

		var allowList = Parameters(default) with
		{
			AllowedSigningAlgorithms = new HashSet<string>(StringComparer.Ordinal) { SigningAlgorithms.RS256 },
		};
		var refused = await validator.ValidateAsync(jwe, allowList);
		Assert.True(refused.TryGetFailure(out var error));
		Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
	}

	[Fact]
	public async Task AnUnsignedEncryptedToken_IsReadUnlessSignaturesAreRequired()
	{
		var jwe = await IssueUnsignedAsync();
		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();

		var opened = await validator.ValidateAsync(jwe, Parameters(default));
		Assert.True(opened.TryGetSuccess(out var token));
		Assert.Equal("user-1", token.Payload.Subject);

		var refused = await validator.ValidateAsync(jwe, Parameters(ValidationOptions.RequireSignedTokens));
		Assert.True(refused.TryGetFailure(out var error));
		Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
	}

	private static Task<string> EncryptAsync(JsonObject claims, string? tokenType, string? contentType)
		=> ServiceProvider.GetRequiredService<IJsonWebTokenEncryptor>().EncryptAsync(
			System.Text.Encoding.UTF8.GetBytes(claims.ToJsonString()),
			EncryptionKey,
			tokenType,
			contentType,
			EncryptionAlgorithms.KeyManagement.RsaOaep256,
			EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
			TestContext.Current.CancellationToken);

	private static JsonObject Claims() => new()
	{
		[JwtClaimTypes.Issuer] = "test-issuer",
		[JwtClaimTypes.Subject] = "user-1",
	};

	// RFC 7519 section 7.2 step 8, names case-insensitive per section 5.2: under cty JWT a JSON object is a
	// malformed nested JWT, not a claims set.
	[Theory]
	[InlineData(JsonWebTokenTypes.Jwt)]
	[InlineData("jwt")]
	public async Task AJsonObjectUnderCtyJwt_IsAMalformedNestedJwt(string contentType)
	{
		var jwe = await EncryptAsync(Claims(), tokenType: null, contentType);

		var result = await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>()
			.ValidateAsync(jwe, Parameters(default));

		Assert.True(result.TryGetFailure(out var error));
		Assert.Equal(JwtError.MalformedToken, error.Error);
	}

	// The claims set takes the JWE's typ, so a required type is checked against that header.
	[Theory]
	[InlineData(null, false)]
	[InlineData(JsonWebTokenTypes.Jwt, false)]
	[InlineData("at+jwt", true)]
	public async Task TheJweTyp_IsTheTypeOfTheClaimsSet(string? tokenType, bool accepted)
	{
		var jwe = await EncryptAsync(Claims(), tokenType, contentType: null);

		var result = await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(
			jwe,
			Parameters(default) with { TokenTypes = TokenTypePolicy.Exactly("at+jwt") });

		if (accepted)
		{
			Assert.True(result.TryGetSuccess(out _));
		}
		else
		{
			Assert.True(result.TryGetFailure(out var error));
			Assert.Equal(JwtError.InvalidTokenType, error.Error);
		}
	}

	[Theory]
	[InlineData("issuer")]
	[InlineData("lifetime")]
	public async Task TheClaimsOfAClaimsSet_AreValidated(string check)
	{
		var claims = Claims();
		ValidationParameters parameters;
		switch (check)
		{
			case "issuer":
				parameters = Parameters(ValidationOptions.ValidateIssuer) with
				{
					ValidateIssuer = issuer => Task.FromResult(issuer == "another-issuer"),
				};
				break;

			case "lifetime":
				claims[JwtClaimTypes.ExpiresAt] = TimeProvider.System.GetUtcNow().AddHours(-1).ToUnixTimeSeconds();
				parameters = Parameters(ValidationOptions.ValidateLifetime);
				break;

			default:
				throw new ArgumentOutOfRangeException(nameof(check), check, null);
		}

		var jwe = await EncryptAsync(claims, tokenType: null, contentType: null);
		var validator = ServiceProvider.GetRequiredService<IJsonWebTokenValidator>();

		Assert.True((await validator.ValidateAsync(jwe, Parameters(default))).TryGetSuccess(out _));
		Assert.True((await validator.ValidateAsync(jwe, parameters)).TryGetFailure(out _));
	}
}
