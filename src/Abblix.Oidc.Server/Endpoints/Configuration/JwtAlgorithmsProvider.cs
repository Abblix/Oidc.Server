// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Oidc.Server.Features.Tokens.Formatters;

namespace Abblix.Oidc.Server.Endpoints.Configuration;

/// <summary>
/// Provides JWT algorithm metadata by delegating to JWT creator and validator.
/// </summary>
/// <param name="jwtCreator">Lists the algorithms the server signs and encrypts with.</param>
/// <param name="jwtValidator">Lists the algorithms the server verifies and decrypts with.</param>
/// <param name="encryptionAlgorithms">Tells which key types a key management algorithm is carried out with, so that one
/// no client can hold a key for is not advertised. Without it every registered algorithm is.</param>
public sealed class JwtAlgorithmsProvider(
	IJsonWebTokenCreator jwtCreator,
	IJsonWebTokenValidator jwtValidator,
	EncryptionAlgorithmsProvider? encryptionAlgorithms = null) : IJwtAlgorithmsProvider
{
	/// <summary>
	/// HMAC algorithms are excluded from every client-addressed response-signing list: per
	/// OIDC Core §10.1 an HS* signature uses the client_secret as the key, but this server
	/// persists client secrets as SHA-512 hashes (except the client_secret_jwt case), so it
	/// cannot derive the HMAC key at signing time. Advertising HS* let a client register it
	/// via DCR and then fail with a server error on the first issued token. The JWT layer
	/// itself still supports HMAC signers - the constraint is about key availability here,
	/// not signing capability.
	/// </summary>
	internal static readonly string[] HmacAlgorithms =
		[SigningAlgorithms.HS256, SigningAlgorithms.HS384, SigningAlgorithms.HS512];

	private IEnumerable<string> ClientAddressedSigningAlgorithms
		=> jwtCreator.SignedResponseAlgorithmsSupported.Where(alg => !HmacAlgorithms.Contains(alg));

	/// <inheritdoc />
	public IEnumerable<string> SignedResponseAlgorithmsSupported => ClientAddressedSigningAlgorithms;

	/// <inheritdoc />
	public IEnumerable<string> SigningAlgorithmsSupported => jwtValidator.SigningAlgorithmsSupported;

	/// <summary>
	/// RFC 8414 §2 and OpenID Connect Discovery 1.0 §3 both state the value "none" MUST NOT appear
	/// in token_endpoint_auth_signing_alg_values_supported - a client authenticates by signing a
	/// JWT assertion, so an unsecured assertion would prove nothing. HS* stay because
	/// client_secret_jwt legitimately keys on the shared client secret.
	/// </summary>
	public IEnumerable<string> TokenEndpointAuthSigningAlgValuesSupported
		=> jwtValidator.SigningAlgorithmsSupported.Where(alg => alg != SigningAlgorithms.None);

	/// <summary>
	/// CIBA Core §7.1.1 requires the signed backchannel authentication request to use an asymmetric
	/// algorithm, so both "none" and the symmetric HS* algorithms are excluded here.
	/// </summary>
	public IEnumerable<string> BackChannelAuthenticationRequestSigningAlgValuesSupported
		=> jwtValidator.SigningAlgorithmsSupported.Where(
			alg => alg != SigningAlgorithms.None && !HmacAlgorithms.Contains(alg));

	/// <inheritdoc />
	public IEnumerable<string> DpopSigningAlgorithmsSupported
		=> jwtValidator.SigningAlgorithmsSupported.Where(DPoPAlgorithms.Allowed.Contains);

	/// <inheritdoc />
	public IEnumerable<string> RequestObjectEncryptionAlgValuesSupported => jwtValidator.EncryptionAlgorithmsSupported;

	/// <inheritdoc />
	public IEnumerable<string> RequestObjectEncryptionEncValuesSupported => jwtValidator.EncryptionMethodsSupported;

	/// <inheritdoc />
	public IEnumerable<string> AuthorizationSigningAlgValuesSupported => ClientAddressedSigningAlgorithms;

	/// <summary>
	/// The key management algorithms the creator encrypts with, less the symmetric ones OpenID Connect Core 1.0 section
	/// 10.2 derives no key for from the client secret (it covers "the AES key wrapping or direct encryption algorithm
	/// used"), which no client holds a key for.
	/// </summary>
	private IEnumerable<string> EncryptedResponseAlgorithmsSupported
		=> jwtCreator.EncryptedResponseAlgorithmsSupported.Where(
			algorithm => encryptionAlgorithms is null ||
			             ClientSecretEncryptionKey.CanBeServed(encryptionAlgorithms, algorithm));

	/// <inheritdoc />
	public IEnumerable<string> AuthorizationEncryptionAlgValuesSupported => EncryptedResponseAlgorithmsSupported;

	/// <inheritdoc />
	public IEnumerable<string> AuthorizationEncryptionEncValuesSupported => jwtValidator.EncryptionMethodsSupported;

	/// <inheritdoc />
	public IEnumerable<string> IntrospectionSigningAlgValuesSupported => ClientAddressedSigningAlgorithms;

	/// <inheritdoc />
	public IEnumerable<string> IntrospectionEncryptionAlgValuesSupported => EncryptedResponseAlgorithmsSupported;

	/// <inheritdoc />
	public IEnumerable<string> IntrospectionEncryptionEncValuesSupported => jwtValidator.EncryptionMethodsSupported;
}
