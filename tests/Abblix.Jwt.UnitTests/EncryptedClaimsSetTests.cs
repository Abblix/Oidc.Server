// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7519 section 3 and Appendix A.1: a JWE's plaintext may be the claims set itself. Only a nested JWT
// carries cty (section 5.2).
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

	[Fact]
	public async Task AnUnsignedEncryptedToken_EncryptsTheClaimsSet()
	{
		var jwe = await IssueUnsignedAsync();

		var header = JsonNode.Parse(Base64Url.DecodeFromChars(jwe.Split('.')[0]))!.AsObject();
		Assert.False(header.ContainsKey(JwtClaimTypes.ContentType));

		var claims = JsonNode.Parse(await DecryptAsync(jwe))!.AsObject();
		Assert.Equal("user-1", claims[JwtClaimTypes.Subject]!.GetValue<string>());
	}

	// OpenID Connect Core 1.0 section 2 has an encrypted ID token be a nested JWT, so that stays the default,
	// and the claims-set form is asked for by name.
	[Fact]
	public async Task ATokenWithNoSigningKey_StaysANestedJwt()
	{
		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.None },
			Payload = { Issuer = "test-issuer", Subject = "user-1" },
		};
		var jwe = await ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, null, EncryptionKey);

		var nested = (await DecryptAsync(jwe)).Split('.');
		Assert.Equal(3, nested.Length);
		Assert.Empty(nested[2]);
	}

	// A creator a host wrote before the claims-set form existed encrypts the nested form it already produces.
	[Fact]
	public async Task ACreatorWithoutTheClaimsSetForm_EncryptsTheNestedJwt()
	{
		var token = new JsonWebToken();
		IJsonWebTokenCreator creator = new HostCreator();

		Assert.Equal(
			"unsigned, X-ALG, X-ENC",
			await creator.EncryptClaimsAsync(token, EncryptionKey, "X-ALG", "X-ENC"));
	}

	private sealed class HostCreator : IJsonWebTokenCreator
	{
		public IEnumerable<string> SignedResponseAlgorithmsSupported => [];

		public IEnumerable<string> EncryptedResponseAlgorithmsSupported => [];

		public Task<string> IssueAsync(
			JsonWebToken token,
			JsonWebKey? signingKey,
			JsonWebKey? encryptionKey = null,
			string keyEncryptionAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
			string contentEncryptionAlgorithm = EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512)
			=> Task.FromResult(
				$"{(signingKey is null ? "unsigned" : "signed")}, {keyEncryptionAlgorithm}, {contentEncryptionAlgorithm}");
	}

	private static async Task<string> DecryptAsync(string jwe)
	{
		var plaintext = await ServiceProvider.GetRequiredService<IJsonWebTokenEncryptor>()
			.DecryptAsync(jwe.Split('.'), EncryptionKey.ToAsync(), TestContext.Current.CancellationToken);

		Assert.True(plaintext.TryGetSuccess(out var bytes));
		return Encoding.UTF8.GetString(bytes);
	}
}
