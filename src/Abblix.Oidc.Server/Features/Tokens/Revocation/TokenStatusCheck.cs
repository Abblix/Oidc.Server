// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.Tokens.Revocation;

/// <summary>
/// Refuses a token this server issued that has since been rotated, whose grant family was killed, or that a
/// subject- or session-level cutoff reaches.
/// </summary>
/// <remarks>
/// A step of validating the tokens this server issues, run after the token has been found authentic.
/// <para>
/// The two halves come from different stores and answer different questions, which is why the cutoff lives
/// behind <see cref="IRevocationCutoffChecker"/> rather than here: this type asks what is recorded about one
/// token, and that one asks what is recorded about the principal behind it.
/// </para>
/// </remarks>
/// <param name="tokenRegistry">The token registry used to check token status.</param>
/// <param name="cutoffChecker">Decides whether a revocation cutoff reaches this token.</param>
/// <param name="grantRevocation">Revokes the grant of a replayed refresh token.</param>
/// <param name="clientInfoProvider">Finds the client of a replayed refresh token, whose lifetimes say how long its
/// grant stays revoked; without it the grant is revoked until the replayed token expires.</param>
/// <param name="issuerProvider">Names this server, whose tokens alone can revoke a grant; without it every token
/// can.</param>
public sealed class TokenStatusCheck(
	ITokenRegistry tokenRegistry,
	IRevocationCutoffChecker cutoffChecker,
	GrantRevocation grantRevocation,
	IClientInfoProvider? clientInfoProvider,
	IIssuerProvider? issuerProvider)
{
	private readonly ITokenRegistry _tokenRegistry = tokenRegistry;
	private readonly IRevocationCutoffChecker _cutoffChecker = cutoffChecker;

	/// <summary>
	/// <paramref name="token"/> when nothing recorded refuses it, otherwise the refusal.
	/// </summary>
	/// <param name="token">The token, already found authentic.</param>
	/// <param name="options">What the caller validates, which decides whether a cutoff applies.</param>
	public async Task<Result<JsonWebToken, JwtValidationError>> CheckAsync(
		JsonWebToken token,
		ValidationOptions options)
	{
		// Chain of Responsibility: the principal, the grant family, then the token; the first refusal answers.
		var refusal = await CutoffRefusalAsync(token, options)
		              ?? await GrantFamilyRefusalAsync(token)
		              ?? await TokenStatusRefusalAsync(token, options);

		return refusal is null ? token : refusal;
	}

	/// <summary>
	/// Whether this check and <paramref name="other"/> read the same records, so one of them is enough.
	/// </summary>
	internal bool ReadsTheRecordsOf(TokenStatusCheck other)
		=> ReferenceEquals(_tokenRegistry, other._tokenRegistry) && ReferenceEquals(_cutoffChecker, other._cutoffChecker);

	/// <summary>
	/// The refusal a revocation cutoff on the principal behind <paramref name="token"/> produces, if any.
	/// </summary>
	private async Task<JwtValidationError?> CutoffRefusalAsync(JsonWebToken token, ValidationOptions options)
	{
		// Before the jti-guarded links, as a cutoff is about the principal and jti is optional (RFC 7519 section
		// 4.1.7). Only with lifetime validation: an id_token_hint names an ended session and must not be refused.
		if (!options.HasFlag(ValidationOptions.ValidateLifetime))
			return null;

		return await _cutoffChecker.CheckAsync(token.Payload);
	}

	/// <summary>
	/// The refusal a revoked grant family produces for an identified <paramref name="token"/> exercising it.
	/// </summary>
	private async Task<JwtValidationError?> GrantFamilyRefusalAsync(JsonWebToken token)
	{
		// A revoked grant outlives any token: once one member's replay trips it, every member, active ones included,
		// is rejected on next use (RFC 9700 section 4.14.2).
		if (token.Payload is not { JwtId: not null, GrantId: { } grantId })
			return null;

		var status = await _tokenRegistry.GetStatusAsync(grantId);
		return status switch
		{
			JsonWebTokenStatus.Revoked => new JwtValidationError(JwtError.TokenRevoked, "Refresh token family was revoked"),
			JsonWebTokenStatus.Unknown or JsonWebTokenStatus.Used => null,
			_ => throw new ArgumentOutOfRangeException(nameof(token), status, "A token status without a family verdict."),
		};
	}

	/// <summary>
	/// The refusal what is recorded about an identified <paramref name="token"/> itself produces, if any.
	/// </summary>
	private async Task<JwtValidationError?> TokenStatusRefusalAsync(JsonWebToken token, ValidationOptions options)
	{
		if (token.Payload.JwtId is not { } jwtId)
			return null;

		switch (await _tokenRegistry.GetStatusAsync(jwtId))
		{
			case JsonWebTokenStatus.Used:
				// Replay of a superseded (rotated) token. We cannot tell an attacker from a lagging client,
				// so revoke the whole grant family; the active token dies with it on its next use.
				if (IssuedHere(token, options))
					await grantRevocation.RevokeAsync(token.Payload, await TokenClientAsync(token.Payload));

				return new JwtValidationError(JwtError.TokenAlreadyUsed, "Token was already used");

			case JsonWebTokenStatus.Revoked:
				return new JwtValidationError(JwtError.TokenRevoked, "Token was revoked");

			case JsonWebTokenStatus.Unknown:
				// Accepted, as an ordinary token has no record. Spelled out so a status added later is not accepted silently.
				break;
		}

		return null;
	}

	/// <summary>
	/// Whether this server issued the token: its issuer is this server, and the caller had that claim validated.
	/// </summary>
	private bool IssuedHere(JsonWebToken token, ValidationOptions options)
		=> issuerProvider is null ||
		   options.HasFlag(ValidationOptions.ValidateIssuer) &&
		   token.Payload.Issuer == issuerProvider.GetIssuer();

	/// <summary>
	/// The client the token was issued to, or null where it names none or none is found.
	/// </summary>
	private async Task<ClientInfo?> TokenClientAsync(JsonWebTokenPayload payload)
		=> clientInfoProvider is not null && payload is { GrantId: not null, ClientId: { } clientId }
			? await clientInfoProvider.TryFindClientAsync(clientId)
			: null;
}
