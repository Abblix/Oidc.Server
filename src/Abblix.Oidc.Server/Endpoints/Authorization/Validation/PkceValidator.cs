// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ReusePrevention;
using Abblix.Utils;
using Microsoft.Extensions.Options;
using static Abblix.Oidc.Server.Model.AuthorizationRequest;


namespace Abblix.Oidc.Server.Endpoints.Authorization.Validation;

/// <summary>
/// Validates the PKCE (Proof Key for Code Exchange) parameters in an authorization request.
/// PKCE adds another layer of security for the OAuth 2.0 authorization code flow,
/// particularly in public clients. It ensures that the authorization request conforms to
/// the standards defined in RFC 7636 (specifically, see Section 4.3 for client validation requirements).
/// </summary>
/// <param name="reuseDetector">Detects a client repeating a code_challenge across authorization requests
/// when reuse detection is enabled (RFC 9700 Section 2.1.1).</param>
public class PkceValidator(
	IAuthorizationValueReuseDetector reuseDetector) : IAuthorizationContextValidator
{
	/// <summary>
	/// The code challenge methods the token endpoint can verify a code verifier against.
	/// </summary>
	private static readonly HashSet<string> SupportedMethods = new(
		[CodeChallengeMethods.Plain, CodeChallengeMethods.S256, CodeChallengeMethods.S512],
		StringComparer.Ordinal);

	/// <summary>
	/// Validates the PKCE-related parameters in the authorization request against the client's
	/// configuration. This method checks for compliance with PKCE specifications as outlined in RFC 7636,
	/// with particular attention to the guidelines in Section 4.3 of the document.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="context">The validation context containing client information and request details.</param>
	/// <returns>
	/// An AuthorizationRequestValidationError if the validation fails due to non-compliance with PKCE requirements,
	/// or null if the request is valid. Refer to Section 4.3 of RFC 7636 for more details.
	/// </returns>
	public async Task<AuthorizationRequestValidationError?> ValidateAsync(TenantDefinition tenant, AuthorizationValidationContext context)
	{
		// RFC 7636 section 4.4.1: an unsupported code_challenge_method is invalid_request at the redirect URI.
		// Checked whatever the challenge holds, and only where a code is issued.
		if (context.Request.ResponseType.HasFlag(ResponseTypes.Code) &&
		    context.Request.CodeChallengeMethod is { } method &&
		    !SupportedMethods.Contains(method))
		{
			return context.InvalidRequest("The PKCE code challenge method is not supported");
		}

		var profile = SecurityProfileRequirements.For(context.ClientInfo, tenant.DefaultSecurityProfile);

		return context.Request.CodeChallenge is { } codeChallenge && codeChallenge.HasValue()
			? await ValidatePresentedChallengeAsync(tenant, context, profile, codeChallenge)
			: ValidateMissingChallenge(context, profile);
	}

	/// <summary>
	/// The rules a request carrying a code_challenge answers to: the method the profile and the client allow,
	/// and a value not used before.
	/// </summary>
	private async Task<AuthorizationRequestValidationError?> ValidatePresentedChallengeAsync(
		TenantDefinition tenant,
		AuthorizationValidationContext context,
		SecurityProfileRequirements profile,
		string codeChallenge)
	{
		// draft-ietf-oauth-v2-1-17 section 4.1.1, RFC 7636 section 4.2: a malformed challenge no verifier
		// could match is refused here, where the client learns why; only where a code is issued.
		if (context.Request.ResponseType.HasFlag(ResponseTypes.Code) && !CodeChallenge.IsWellFormed(codeChallenge))
			return context.InvalidRequest("The PKCE code challenge is malformed");

		// RFC 7636 section 4.3: the method defaults to plain, written into the request so the checks below and the
		// token endpoint use the same one. Only where a code is issued.
		if (context.Request.CodeChallengeMethod is null && context.Request.ResponseType.HasFlag(ResponseTypes.Code))
			context.Request = context.Request with { CodeChallengeMethod = CodeChallengeMethods.Plain };

		// Before the per-client plain check, so a profile pinning S256 (FAPI 2.0) cannot be loosened by
		// PlainPkceAllowed; an omitted method is plain and fails here too.
		if (profile.RequireS256CodeChallenge &&
		    context.Request.CodeChallengeMethod != CodeChallengeMethods.S256)
		{
			return context.InvalidRequest(
				"The security profile requires the S256 PKCE code challenge method");
		}

		if (context.Request.CodeChallengeMethod == CodeChallengeMethods.Plain &&
		    !AcceptsPlain(tenant, context.ClientInfo))
		{
			return context.InvalidRequest("The client is not allowed PKCE plain method");
		}

		// A code_challenge must be transaction-specific (RFC 9700 section 2.1.1). When reuse detection is on,
		// reject a value this client already used for a previously issued authorization code.
		if (await reuseDetector.IsReusedAsync(tenant, context.ClientInfo.ClientId, Parameters.CodeChallenge, codeChallenge))
		{
			return context.InvalidRequest("The PKCE code_challenge must be unique per authorization request");
		}

		return null;
	}

	/// <summary>
	/// Whether <paramref name="client"/> may send a plain code challenge at <paramref name="tenant"/>: it is allowed
	/// plain, and its security profile does not require S256. The one answer this validator refuses plain by and the
	/// discovery document lists plain by.
	/// </summary>
	internal static bool AcceptsPlain(TenantDefinition tenant, ClientInfo client)
		=> client.PlainPkceAllowed &&
		   !SecurityProfileRequirements.For(client, tenant.DefaultSecurityProfile).RequireS256CodeChallenge;

	/// <summary>
	/// The rule a request without a code_challenge answers to: refused when PKCE is required of it.
	/// </summary>
	private static AuthorizationRequestValidationError? ValidateMissingChallenge(
		AuthorizationValidationContext context,
		SecurityProfileRequirements profile)
	{
		var pkceRequired = profile.RequirePkce || context.ClientInfo.EffectivePkceRequired;

		// A pure implicit request has no code for a code_challenge to protect, so its absence fails only with a code.
		if (pkceRequired && context.Request.ResponseType.HasFlag(ResponseTypes.Code))
			return context.InvalidRequest("The client requires PKCE code challenge");

		return null;
	}
}
