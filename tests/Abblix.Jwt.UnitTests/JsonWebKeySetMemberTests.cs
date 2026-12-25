// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7517 section 5: a JWK in a set that is not understood is ignored, so the other keys still verify.
public class JsonWebKeySetMemberTests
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
	[InlineData("""{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""")]
	[InlineData("""{"kty":"RSA","n":"!!!","e":"AQAB"}""")]
	[InlineData("""{"kty":"RSA","e":"AQAB"}""")]
	[InlineData("""{"kty":"EC","crv":"P-256","x":{},"y":"AQAB"}""")]
	[InlineData("""{"kty":"EC","crv":"P-256","x":"AQAB"}""")]
	[InlineData("""{"kty":"EC","crv":"secp256k1","x":"AQAB","y":"AQAB"}""")]
	[InlineData("""{"kty":5}""")]
	[InlineData("""{"kid":"no-type"}""")]
	[InlineData("""5""")]
	[InlineData("""null""")]
	public async Task AKeySetMemberNotUnderstood_IsIgnored_AndTheOthersStillVerify(string member)
	{
		var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
		var publicKey = JsonSerializer.Serialize(signingKey.Sanitize(includePrivateKeys: false));
		var set = JsonSerializer.Deserialize<JsonWebKeySet>($$"""{"keys":[{{member}},{{publicKey}}]}""")!;

		var token = new JsonWebToken
		{
			Header = { Algorithm = SigningAlgorithms.RS256 },
			Payload = { Issuer = "test-issuer", Audiences = ["test-audience"] },
		};
		var jwt = await ServiceProvider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, signingKey);

		var result = await ServiceProvider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(
			jwt,
			new ValidationParameters
			{
				TokenTypes = TokenTypePolicy.CheckedByCaller,
				Options = ValidationOptions.RequireSignedTokens,
				ResolveIssuerSigningKeys = _ => set.Keys.ToAsyncEnumerable(),
			});

		Assert.Equal(signingKey.KeyId, Assert.Single(set.Keys).KeyId);
		Assert.True(result.TryGetSuccess(out _));
	}

	// A single key has nothing to fall back on, so one not understood is still refused.
	[Theory]
	[InlineData("""{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""")]
	[InlineData("""{"kty":"RSA","n":"!!!","e":"AQAB"}""")]
	public void ASingleKeyNotUnderstood_IsStillRefused(string json)
	{
		Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKey>(json));
	}

	[Theory]
	[InlineData("""{"keys":{"kty":"oct","k":"AQID"}}""")]
	[InlineData("""{"keys":"none"}""")]
	public void AKeysMemberThatIsNotAnArray_IsRefused(string json)
	{
		Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKeySet>(json));
	}

	[Theory]
	[InlineData("{}")]
	[InlineData("""{"keys":null}""")]
	public void AKeySetWithoutKeys_HoldsNone(string json)
		=> Assert.Empty(JsonSerializer.Deserialize<JsonWebKeySet>(json)!.Keys);

	[Fact]
	public void AKeySet_IsWrittenAsItIsRead()
	{
		var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature).Sanitize(includePrivateKeys: false);

		var json = JsonSerializer.Serialize(new JsonWebKeySet([key]));

		Assert.Equal($$"""{"keys":[{{JsonSerializer.Serialize(key)}}]}""", json);
	}

	[Fact]
	public void KeysWithTheirPrivateMembers_AreReadBackWhole()
	{
		var keys = new JsonWebKeySet(
		[
			JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
			JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256),
			JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS256),
		]);
		var json = JsonSerializer.Serialize(keys);

		var read = JsonSerializer.Deserialize<JsonWebKeySet>(json)!;

		Assert.All(read.Keys, key => Assert.True(key.HasPrivateKey));
		Assert.Equal(json, JsonSerializer.Serialize(read));
	}
}
