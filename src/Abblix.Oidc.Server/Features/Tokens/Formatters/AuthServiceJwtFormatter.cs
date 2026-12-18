// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens.Formatters;

/// <summary>
/// Provides functionality to format and sign JSON Web Tokens (JWTs) specifically for use within the authentication
/// service. This class processes tokens issued by the authentication service itself, including access tokens,
/// refresh tokens and Registration Access Tokens generated during client registration via the dynamic registration API.
/// It leverages signing and optional encryption to generate JWTs that authenticate and authorize internal service
/// operations.
/// </summary>
/// <param name="issuer">Issues the JWT once the profile in force admits its algorithms.</param>
/// <param name="serviceKeysProvider">The provider that supplies cryptographic keys used for signing and
/// encrypting JWTs.</param>
/// <param name="encryptionAlgorithms">Tells which server keys may be used with a key management algorithm.</param>
/// <param name="signingAlgorithms">Tells which algorithms a key signs with.</param>
public class AuthServiceJwtFormatter(
	ProfiledJwtIssuer issuer,
	IAuthServiceKeysProvider serviceKeysProvider,
	EncryptionAlgorithmsProvider encryptionAlgorithms,
	SigningAlgorithmsProvider signingAlgorithms) : IAuthServiceJwtFormatter
{
	/// <inheritdoc />
	/// <remarks>
	/// A refresh token is named for the tenant and creation it is signed at, in the payload of
	/// <paramref name="token"/> itself, since the server accepts a refresh token only at the one it names.
	/// </remarks>
	public async Task<string> FormatAsync(
		TenantDefinition tenant,
		JsonWebToken token,
		ClientInfo? client,
		ServiceJwtEncryption encryption)
	{
		var profile = SecurityProfileRequirements.For(tenant, client);

		if (JwtTypeName.Matches(token.Header.Type, JwtTypes.RefreshToken))
			RefreshTokenTenant.Name(token.Payload, TenantKey.PartitionOf(tenant));

		// The issuing service set the algorithm and pinned kid in the header; the kid only selects the key, as the
		// signer restamps it.
		var signingCredentials = await serviceKeysProvider.GetSigningKeys(tenant, true)
			.FirstByAlgorithmAsync(token.Header.Algorithm, token.Header.KeyId, signingAlgorithms.CanSign);

		// Opt-out: this token type is configured signed only, so the server's encryption keys are not even
		// resolved, mirroring the client formatter's JARM signed-only branch.
		if (encryption.Encrypt == false)
			return await issuer.IssueAsync(profile, token, signingCredentials);

		// A policy may name the key (a token for another party); else the server's own are picked by algorithm and
		// kid, skipping RSA1_5 keys a profile forbids (FAPI 1.0 Part 2 section 8.6.1).
		var encryptingCredentials = encryption.Key
			?? await serviceKeysProvider.GetEncryptionKeys(tenant)
				.Where(key => key.Algorithm is not { } declared || profile.PermitsKeyManagementAlgorithm(declared))
				.FirstByAlgorithmAsync(
					encryption.KeyManagementAlgorithm, encryption.KeyId, encryptionAlgorithms.CanEncrypt);

		if (encryptingCredentials is null)
		{
			// Refuse rather than send a readable JWS the host would never learn of; keys from an external custodian escape
			// the startup check.
			if (encryption.Encrypt == true)
			{
				throw new InvalidOperationException(
					$"Encryption is required for this token type, but no encryption key is available. " +
					$"Configure a server encryption key, or set the token type's " +
					$"{nameof(ServiceTokenOptions.Encrypt)} to false to issue it as a signed JWS.");
			}

			// Nothing was stated, so an absent key means encryption is not configured: issue a signed JWS.
			return await issuer.IssueAsync(profile, token, signingCredentials);
		}

		return await issuer.IssueAsync(
			profile,
			token,
			signingCredentials,
			encryptingCredentials,
			KeyEncryptionAlgorithm(encryption, encryptingCredentials),
			encryption.ContentEncryptionAlgorithm);
	}

	/// <summary>
	/// The key-management algorithm a token is encrypted under. A key the policy carries is another party's, so the
	/// algorithm that party declares for it comes first: RFC 8725 section 3.1 binds each key to one algorithm. Then the
	/// policy's, which selected a server key able to perform it, else the key's declared alg (RFC 7517 section 4.4),
	/// else the default.
	/// </summary>
	private static string KeyEncryptionAlgorithm(ServiceJwtEncryption encryption, JsonWebKey encryptingCredentials)
		=> encryption.Key?.Algorithm
			?? encryption.KeyManagementAlgorithm
			?? encryptingCredentials.Algorithm
			?? EncryptionAlgorithms.KeyManagement.RsaOaep256;
}
