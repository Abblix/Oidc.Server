// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;

namespace Abblix.Jwt.Signing;

/// <summary>
/// RSA signature implementation for JWS (JSON Web Signature).
/// Supports signing and verification using RS256, RS384, RS512 (PKCS#1 v1.5) and PS256, PS384, PS512 (PSS) algorithms.
/// Implements RFC 7518 Section 3.3 (Digital Signature with RSASSA-PKCS1-v1_5) and
/// Section 3.5 (Digital Signature with RSASSA-PSS).
/// </summary>
internal sealed class RsaSigner(string algorithm) : ISignatureAlgorithm<RsaJsonWebKey>
{
	/// <summary>
	/// RFC 7518 requires the same floor of both families this class implements. Section 3.3, for
	/// RS256/RS384/RS512: "A key of size 2048 bits or larger MUST be used with these algorithms." Section
	/// 3.5, for PS256/PS384/PS512, says it of the singular: "with this algorithm."
	/// </summary>
	/// <remarks>
	/// Enforced here AND at the signing seam, because they are different doors and neither covers the
	/// other. A key whose private half lives with a custodian never reaches this class FOR SIGNING - the
	/// seam is what refuses it there. It reaches this class for every VERIFICATION, because verification
	/// is always local: the validator resolves the keyed algorithm by key type and never consults the
	/// seam. So the floor below runs in both directions, and deleting it would leave a custodian
	/// deployment with nothing refusing an undersized key published in a peer's JWKS.
	/// </remarks>
	private const int MinimumKeySizeBits = KeySizeFloors.MinimumRsaKeyBits;

	private readonly (HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) _parameters = GetAlgorithmParameters(algorithm);

	/// <inheritdoc />
	public string Algorithm => algorithm;

	/// <inheritdoc />
	/// <remarks>RFC 7518 sections 3.3 and 3.5: a key of 2048 bits or larger, measured from the modulus as
	/// <see cref="Sign"/> and <see cref="Verify"/> measure it, so a key they would refuse is not chosen.</remarks>
	public bool Accepts(RsaJsonWebKey key) => key.ModulusBitLength() >= MinimumKeySizeBits;

	/// <inheritdoc />
	public byte[] Sign(RsaJsonWebKey key, byte[] data)
	{
		// Measured by ModulusBitLength, not RSA.KeySize. Nothing upstream vets the host's key, so without this a
		// deployment mints RS256 over 1024 bits and every peer accepts it.
		var bits = key.ModulusBitLength();
		if (bits < MinimumKeySizeBits)
			throw new ArgumentException(
				$"The signing key (kid={key.KeyId}) has a {bits}-bit modulus. {algorithm} requires at " +
				$"least {MinimumKeySizeBits} bits per RFC 7518 " +
				$"{KeySizeFloors.RsaSectionFor(algorithm)}.",
				nameof(key));

		using var rsa = key.ToRsa();
		return rsa.SignData(data, _parameters.hashAlgorithm, _parameters.padding);
	}

	/// <inheritdoc />
	public bool Verify(RsaJsonWebKey key, byte[] data, byte[] signature)
	{
		// An undersized key is refused without verifying, or a peer downgrades us by publishing a weak one; false, not
		// a throw, as an outsider's key is no fault of the caller.
		if (key.ModulusBitLength() < MinimumKeySizeBits)
			return false;

		using var rsa = key.ToRsa();
		return rsa.VerifyData(data, signature, _parameters.hashAlgorithm, _parameters.padding);
	}

	/// <summary>
	/// Gets the hash algorithm and padding for the specified RSA algorithm.
	/// </summary>
	/// <param name="algorithm">The RSA algorithm (RS256, RS384, RS512, PS256, PS384, PS512).</param>
	/// <returns>A tuple containing the hash algorithm name and RSA signature padding.</returns>
	/// <exception cref="InvalidOperationException">Thrown when the algorithm is not supported.</exception>
	private static (HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) GetAlgorithmParameters(string algorithm)
	{
		return algorithm switch
		{
			SigningAlgorithms.RS256 => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
			SigningAlgorithms.RS384 => (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
			SigningAlgorithms.RS512 => (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
			SigningAlgorithms.PS256 => (HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
			SigningAlgorithms.PS384 => (HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
			SigningAlgorithms.PS512 => (HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
			_ => throw new InvalidOperationException($"Unsupported RSA algorithm: {algorithm}"),
		};
	}
}
