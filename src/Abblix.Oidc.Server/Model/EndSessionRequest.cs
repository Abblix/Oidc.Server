// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using System.Text.Json.Serialization;
using Abblix.Oidc.Server.DeclarativeBinding;


namespace Abblix.Oidc.Server.Model;

/// <summary>
/// Parameters of an RP-initiated logout request to the OpenID Provider's <c>end_session_endpoint</c>,
/// as defined in OpenID Connect RP-Initiated Logout 1.0.
/// </summary>
public record EndSessionRequest
{
	/// <summary>
	/// Wire-level parameter names accepted at the OP's <c>end_session_endpoint</c>
	/// (OpenID Connect RP-Initiated Logout 1.0).
	/// </summary>
	public static class Parameters
	{
		/// <summary>The <c>id_token_hint</c> end-session request parameter carrying a previously issued
		/// ID Token that identifies the end-user being logged out.</summary>
		public const string IdTokenHint = "id_token_hint";

		/// <summary>The <c>logout_hint</c> end-session request parameter; an opaque hint about the
		/// end-user's login identifier when no ID Token hint is available.</summary>
		public const string LogoutHint = "logout_hint";

		/// <summary>The <c>client_id</c> end-session request parameter identifying the relying party.
		/// </summary>
		public const string ClientId = "client_id";

		/// <summary>The <c>post_logout_redirect_uri</c> end-session request parameter naming the URI the
		/// user agent is redirected to after logout completes.</summary>
		public const string PostLogoutRedirectUri = "post_logout_redirect_uri";

		/// <summary>The <c>state</c> end-session request parameter; an opaque value echoed back on the
		/// post-logout redirect for correlation.</summary>
		public const string State = "state";

		/// <summary>The <c>ui_locales</c> end-session request parameter listing preferred UI locales for
		/// the logout confirmation page.</summary>
		public const string UiLocales = "ui_locales";

		/// <summary>The <c>confirmed</c> end-session form field used to carry the end-user's answer to the
		/// logout confirmation prompt back to the OP.</summary>
		public const string Confirmed = "confirmed";
	}

	/// <summary>
	/// The <c>id_token_hint</c>: a previously issued ID Token whose subject identifies the end-user whose
	/// session should be terminated. Recommended by RP-Initiated Logout to authenticate the logout request
	/// and to scope which session is logged out.
	/// </summary>
	[JsonPropertyName(Parameters.IdTokenHint)]
	public string? IdTokenHint { get; set; }

	/// <summary>
	/// The <c>logout_hint</c>: an opaque hint about the end-user's login identifier (such as username or email)
	/// the OpenID Provider may use to identify the session to terminate when an ID Token hint is unavailable.
	/// </summary>
	[JsonPropertyName(Parameters.LogoutHint)]
	public string? LogoutHint { get; set; }

	/// <summary>
	/// The <c>client_id</c> of the relying party initiating the logout, allowing the OP to validate
	/// <see cref="PostLogoutRedirectUri"/> against the URIs registered for that client.
	/// </summary>
	[JsonPropertyName(Parameters.ClientId)]
	public string? ClientId { get; set; }

	/// <summary>
	/// The opaque <c>state</c> value returned unchanged when the user agent is sent back to
	/// <see cref="PostLogoutRedirectUri"/>, used by the relying party to correlate request and callback.
	/// </summary>
	[JsonPropertyName(Parameters.State)]
	public string? State { get; set; }

	/// <summary>
	/// The <c>post_logout_redirect_uri</c>: an absolute URI, pre-registered with the OP, to which the
	/// user agent is redirected once logout completes.
	/// </summary>
	[JsonPropertyName(Parameters.PostLogoutRedirectUri)]
	[AbsoluteUri]
	public Uri? PostLogoutRedirectUri { get; set; }

	/// <summary>
	/// The <c>ui_locales</c> preference list of BCP 47 language tags hinting how the logout confirmation
	/// page should be localized.
	/// </summary>
	[JsonPropertyName(Parameters.UiLocales)]
	[CultureList]
	public IEnumerable<CultureInfo>? UiLocales { get; set; }

	/// <summary>
	/// Carries the End-User's answer to the logout confirmation prompt. OpenID Connect RP-Initiated Logout 1.0
	/// section 2 has the OP ask "if an id_token_hint was not provided or if the supplied ID Token does not belong to
	/// the current OP session with the RP and/or currently logged in End-User". When <c>true</c>, the user has
	/// explicitly approved logout in the interactive UI. When <c>null</c> or <c>false</c>, a logout the End-User has
	/// to be asked about is answered <c>confirmation_required</c>. Encoded via the
	/// <see cref="Parameters.Confirmed"/> form field rather than a wire parameter defined by the specification. It is
	/// taken from a <c>GET</c> as well, unless
	/// <see cref="Common.Configuration.OidcOptions.RequirePostForLogoutConfirmation"/> is set.
	/// </summary>
	[JsonPropertyName(Parameters.Confirmed)]
	public bool? Confirmed { get; set; }
}
