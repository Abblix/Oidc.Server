// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.IdentityModel.Tokens;

namespace Abblix.Jwt.UnitTests;

public static class MicrosoftInterop
{
	public static SecurityKey ToSecurityKey(this JsonWebKey jsonWebKey)
	{
		return jsonWebKey switch
		{
			RsaJsonWebKey rsaKey => new RsaSecurityKey(rsaKey.ToRsa()) { KeyId = rsaKey.KeyId },
			EllipticCurveJsonWebKey ecKey => new ECDsaSecurityKey(ecKey.ToEcdsa()) { KeyId = ecKey.KeyId },
			OctetJsonWebKey { KeyId: var keyId, KeyValue: {} keyValue } => new SymmetricSecurityKey(keyValue) { KeyId = keyId },
			_ => throw new InvalidOperationException($"Unsupported key type: {jsonWebKey.KeyType}"),
		};
	}

	public static SigningCredentials ToSigningCredentials(this JsonWebKey jsonWebKey)
		=> new(jsonWebKey.ToSecurityKey(), jsonWebKey.Algorithm);
}
