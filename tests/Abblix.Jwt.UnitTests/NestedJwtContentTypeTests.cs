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

// RFC 7519 section 5.2: a Nested JWT MUST carry cty "JWT", and a token only signed carries none.
public class NestedJwtContentTypeTests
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

	private static readonly JsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
	private static readonly JsonWebKey EncryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);

	[Fact]
	public async Task ASignedAndEncryptedToken_NamesItsContentAJwt_AndValidates()
	{
		var jwe = await IssueAsync(EncryptionKey);

		Assert.Equal(JsonWebTokenTypes.Jwt, HeaderOf(jwe)[JwtClaimTypes.ContentType]?.GetValue<string>());

		var result = await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(
			jwe,
			new ValidationParameters
			{
				Options = ValidationOptions.RequireSignedTokens,
				ResolveIssuerSigningKeys = _ => SigningKey.ToAsync(),
				ResolveTokenDecryptionKeys = _ => EncryptionKey.ToAsync(),
			});
		Assert.True(result.TryGetSuccess(out _));
	}

	[Fact]
	public async Task ATokenOnlySigned_CarriesNoContentType()
	{
		var jws = await IssueAsync(encryptionKey: null);

		Assert.False(HeaderOf(jws).ContainsKey(JwtClaimTypes.ContentType));
	}

	// OpenID Connect Core 1.0 section 2 has an encrypted ID token be a nested JWT, an unsigned one included.
	[Fact]
	public async Task ATokenWithNoSigningKey_StaysANestedJwt()
	{
		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.None },
			Payload = { Issuer = "test-issuer", Subject = "user-1" },
		};
		var jwe = await ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, null, EncryptionKey);

		Assert.Equal(JsonWebTokenTypes.Jwt, HeaderOf(jwe)[JwtClaimTypes.ContentType]?.GetValue<string>());
	}

	[Fact]
	public async Task AnEncryptorWithoutTheContentTypeMember_StillEncrypts()
	{
		IJsonWebTokenEncryptor encryptor = new EarlierEncryptor(
			ServiceProvider.GetRequiredService<IJsonWebTokenEncryptor>());

		var jwe = await encryptor.EncryptAsync(
			"{}"u8.ToArray(),
			EncryptionKey,
			tokenType: null,
			JsonWebTokenTypes.Jwt,
			EncryptionAlgorithms.KeyManagement.RsaOaep256,
			EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512,
			TestContext.Current.CancellationToken);

		Assert.False(HeaderOf(jwe).ContainsKey(JwtClaimTypes.ContentType));
	}

	private sealed class EarlierEncryptor(IJsonWebTokenEncryptor inner) : IJsonWebTokenEncryptor
	{
		public Task<string> EncryptAsync(
			byte[] plaintext,
			JsonWebKey encryptionKey,
			string? tokenType,
			string keyEncryptionAlgorithm,
			string contentEncryptionAlgorithm,
			CancellationToken cancellationToken = default)
			=> inner.EncryptAsync(
				plaintext, encryptionKey, tokenType, keyEncryptionAlgorithm, contentEncryptionAlgorithm, cancellationToken);

		public Task<Result<byte[], JwtValidationError>> DecryptAsync(
			string[] jwtParts,
			IAsyncEnumerable<JsonWebKey> decryptionKeys,
			CancellationToken cancellationToken = default)
			=> inner.DecryptAsync(jwtParts, decryptionKeys, cancellationToken);
	}

	private static Task<string> IssueAsync(JsonWebKey? encryptionKey)
	{
		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.RS256 },
			Payload = { Issuer = "test-issuer", Audiences = ["test-audience"] },
		};
		return ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, SigningKey, encryptionKey);
	}

	private static JsonObject HeaderOf(string jwt)
		=> JsonNode.Parse(Base64Url.DecodeFromChars(jwt.Split('.')[0]))!.AsObject();
}
