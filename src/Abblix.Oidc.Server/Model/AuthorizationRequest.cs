// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.DeclarativeBinding;
using Abblix.Utils;
using Abblix.Utils.Json;
using Abblix.Oidc.Server.Features.Storages;

namespace Abblix.Oidc.Server.Model;

/// <summary>
/// The set of parameters carried by an OAuth 2.0 / OpenID Connect authorization request to the
/// <c>authorization_endpoint</c> as defined in RFC 6749 section 4.1.1 and OpenID Connect Core 1.0 section 3.1.2.1.
/// Parameters are bound from query string, form body, or a Request Object passed via
/// <see cref="Request"/> / <see cref="RequestUri"/> (OIDC Core section 6).
/// </summary>
[ExternalInput]
public record AuthorizationRequest
{
	/// <summary>
	/// The requested scopes, which specify the access privileges requested as part of the authorization.
	/// Common scopes include 'openid', 'profile', 'email', 'phone', 'address', and 'offline_access'.
	/// </summary>
	[JsonPropertyName(Parameters.Scope)]
	[JsonConverter(typeof(SpaceSeparatedValuesConverter))]
	[SpaceSeparatedString]
	public string[] Scope { get; init => field = value ?? []; } = [];

	/// <summary>
	/// The detailed request for specific claims (user attributes) to be included in the ID token or
	/// returned from the UserInfo endpoint.
	/// </summary>
	[JsonPropertyName(Parameters.Claims)]
	[JsonObject]
    public RequestedClaims? Claims { get; init; }

    /// <summary>
    /// RFC 9396 Rich Authorization Requests stored as the raw wire <see cref="JsonArray"/> so member order and
    /// type-specific payload survive the request → grant → token round-trip without re-serialisation.
    /// </summary>
    [JsonPropertyName(Parameters.AuthorizationDetails)]
    [JsonObject]
    public JsonArray? AuthorizationDetails { get; init; }

	/// <summary>
	/// The OAuth 2.0 <c>response_type</c> parameter (RFC 6749 section 3.1.1, OIDC Core section 3) that selects the grant flow:
	/// <c>code</c> for authorization code,
	/// <c>token</c> for the implicit grant access token,
	/// <c>id_token</c> for the hybrid/implicit ID token.
	/// Multiple values are space-separated and represented here as an array.
	/// </summary>
	/// <remarks>
	/// Deliberately not constrained by a declarative value list: authorization response processors
	/// are registered per flow (the implicit flow is off by default), and the flow validator rejects
	/// an unsupported part with the protocol-level unsupported response type error.
	/// </remarks>
	[JsonPropertyName(Parameters.ResponseType)]
	[JsonConverter(typeof(SpaceSeparatedValuesConverter))]
	[SpaceSeparatedString]
    public string[]? ResponseType { get; init; }

	/// <summary>
	/// The OAuth 2.0 <c>client_id</c> identifying the relying party that issued the request,
	/// per RFC 6749 section 4.1.1. Required for any conformant authorization request.
	/// </summary>
	/// <remarks>
	/// Deliberately not marked as required at the model level: a missing client identifier must
	/// surface as the protocol-level invalid request error produced by the core validation
	/// pipeline, not as a transport-level model-binding failure.
	/// </remarks>
	[JsonPropertyName(Parameters.ClientId)]
	public string? ClientId { get; init; }

	/// <summary>
	/// The OAuth 2.0 <c>redirect_uri</c> (RFC 6749 section 3.1.2) where the authorization response is delivered.
	/// Must be an absolute URI and must exactly match one of the redirect URIs pre-registered for the client.
	/// </summary>
	[JsonPropertyName(Parameters.RedirectUri)]
    [AbsoluteUri]
    public Uri? RedirectUri { get; init; }

	/// <summary>
	/// The opaque <c>state</c> value (RFC 6749 section 4.1.1) returned unchanged in the authorization response
	/// so the client can correlate request and response and protect against cross-site request forgery.
	/// </summary>
	[JsonPropertyName(Parameters.State)]
    public string? State { get; init; }

	/// <summary>
	/// The OAuth 2.0 <c>response_mode</c> parameter (OAuth 2.0 Multiple Response Types / OAuth 2.0 Form Post Response Mode)
	/// selecting how the authorization response is delivered: <c>query</c>, <c>fragment</c>, <c>form_post</c>,
	/// or their JARM JWT-secured variants <c>query.jwt</c>, <c>fragment.jwt</c>, <c>form_post.jwt</c> and <c>jwt</c>.
	/// </summary>
	[JsonPropertyName(Parameters.ResponseMode)]
    [AllowedValues(
        ResponseModes.FormPost, ResponseModes.Fragment, ResponseModes.Query,
        ResponseModes.QueryJwt, ResponseModes.FragmentJwt, ResponseModes.FormPostJwt, ResponseModes.Jwt)]
    public string? ResponseMode { get; init; }

	/// <summary>
	/// The OIDC <c>nonce</c> (OIDC Core section 3.1.2.1) bound into the issued ID Token to prevent token replay.
	/// Required for the implicit and hybrid flows; recommended for the authorization code flow.
	/// </summary>
	[JsonPropertyName(Parameters.Nonce)]
    public string? Nonce { get; init; }

	/// <summary>
	/// The OIDC <c>display</c> parameter (OIDC Core section 3.1.2.1) hinting how the authentication and consent UI
	/// should be rendered: <c>page</c>, <c>popup</c>, <c>touch</c>, or <c>wap</c>.
	/// </summary>
	/// <remarks>
	/// Deliberately not constrained by a declarative value list: a value outside the set is refused by
	/// <see cref="Endpoints.Authorization.Validation.DisplayValidator"/> once the client and the redirect URI are known,
	/// so the client is told at its redirect URI rather than the end user's browser showing a 400.
	/// </remarks>
	[JsonPropertyName(Parameters.Display)]
    public string? Display { get; init; }

	/// <summary>
	/// The OIDC <c>prompt</c> parameter (OIDC Core section 3.1.2.1), "Space-delimited, case-sensitive list of ASCII
	/// string values", controlling whether the authorization server prompts the end user for authentication, account
	/// selection and consent. Values: <c>none</c>, <c>login</c>, <c>consent</c>, <c>select_account</c>, and the
	/// registration extension <c>create</c>; their order in the parameter carries no meaning.
	/// </summary>
	/// <remarks>
	/// A value outside that list is refused with 400 and <c>invalid_request</c>, as Initiating User Registration via
	/// OpenID Connect 1.0, section 4.1, recommends for a value not in <c>prompt_values_supported</c>: by the adapters'
	/// models as the request is read, and by the request object's merge for a value inside a request object.
	/// </remarks>
	[JsonPropertyName(Parameters.Prompt)]
	[JsonConverter(typeof(SpaceSeparatedValuesConverter))]
	[SpaceSeparatedString]
    [AllowedValues(Prompts.Create, Prompts.Consent, Prompts.Login, Prompts.None, Prompts.SelectAccount)]
    public string[]? Prompt { get; init; }

	/// <summary>
	/// The OIDC <c>max_age</c> parameter (OIDC Core section 3.1.2.1) bounding the elapsed time since the last
	/// active end-user authentication. Serialized as an integer number of seconds.
	/// </summary>
	[JsonPropertyName(Parameters.MaxAge)]
	[JsonConverter(typeof(TimeSpanSecondsConverter))]
	[TotalSeconds]
    public TimeSpan? MaxAge { get; init; }

	/// <summary>
	/// The OIDC <c>ui_locales</c> parameter (OIDC Core section 3.1.2.1), a preference-ordered list of BCP 47 language tags
	/// that the client wishes the authorization UI to be rendered in.
	/// </summary>
	[JsonPropertyName(Parameters.UiLocales)]
	[JsonConverter(typeof(CultureListConverter))]
	[CultureList]
    public CultureInfo[]? UiLocales { get; init; }

	/// <summary>
	/// The OIDC <c>claims_locales</c> parameter (OIDC Core section 5.2), preference-ordered BCP 47 language tags
	/// the client prefers when claims are returned in localized form.
	/// </summary>
	[JsonPropertyName(Parameters.ClaimsLocales)]
	[JsonConverter(typeof(CultureListConverter))]
	[CultureList]
    public CultureInfo[]? ClaimsLocales { get; init; }

	/// <summary>
	/// The OIDC <c>id_token_hint</c> (OIDC Core section 3.1.2.1), a previously issued ID Token used as a hint about
	/// the end-user's current or past authenticated session, typically combined with <c>prompt=none</c>.
	/// </summary>
	[JsonPropertyName(Parameters.IdTokenHint)]
    public string? IdTokenHint { get; init; }

	/// <summary>
	/// The OIDC <c>login_hint</c> (OIDC Core section 3.1.2.1) suggesting the login identifier (such as an email or phone)
	/// that the authorization server should use to pre-fill the authentication UI.
	/// </summary>
	[JsonPropertyName(Parameters.LoginHint)]
    public string? LoginHint { get; init; }

	/// <summary>
	/// The OIDC <c>acr_values</c> (OIDC Core section 3.1.2.1), a preference-ordered list of Authentication Context Class
	/// Reference values that the client requests the authorization server to satisfy during authentication.
	/// </summary>
	[JsonPropertyName(Parameters.AcrValues)]
	[JsonConverter(typeof(SpaceSeparatedValuesConverter))]
	[SpaceSeparatedString]
    public string[]? AcrValues { get; init; }

	/// <summary>
	/// The PKCE <c>code_challenge</c> (RFC 7636 section 4.3), a high-entropy value derived from the client-held
	/// <c>code_verifier</c> using <see cref="CodeChallengeMethod"/>. Required for public clients to defend
	/// the authorization code against interception.
	/// </summary>
	[JsonPropertyName(Parameters.CodeChallenge)]
    public string? CodeChallenge { get; init; }

	/// <summary>
	/// The PKCE <c>code_challenge_method</c> (RFC 7636 section 4.3) declaring how <see cref="CodeChallenge"/> was
	/// derived from the code verifier. <c>S256</c> is required by current best-practice profiles; <c>plain</c>
	/// is supported only for legacy compatibility.
	/// </summary>
	/// <remarks>
	/// Deliberately not constrained by a declarative value list: RFC 7636, section 4.4.1, requires an unsupported
	/// method be answered with an authorization error response, which
	/// <see cref="Endpoints.Authorization.Validation.PkceValidator"/> sends to the client's redirect URI once the client
	/// and the redirect URI are known.
	/// </remarks>
	[JsonPropertyName(Parameters.CodeChallengeMethod)]
    public string? CodeChallengeMethod { get; init; }

	/// <summary>
	/// A JWT (JSON Web Token) that encapsulates the entire authorization request as its payload.
	/// This parameter is often used to transmit the request securely.
	/// </summary>
	[JsonPropertyName(Parameters.Request)]
	public string? Request { get; init; }

	/// <summary>
	/// A URI referencing the Request Object carrying the authorization request parameters as JWT claims:
	/// either an HTTPS URL hosted by the client (OpenID Connect Core section 6.2) or the
	/// <c>urn:ietf:params:oauth:request_uri:</c> value issued by the pushed authorization request
	/// endpoint (RFC 9126 section 2.2). Both forms are absolute URIs; scheme-specific rules are enforced
	/// by the request object fetchers.
	/// </summary>
	[JsonPropertyName(Parameters.RequestUri)]
	[AbsoluteUri]
	public Uri? RequestUri { get; init; }

	/// <summary>
	/// The pushed authorization request URN (RFC 9126) this request was resolved from, populated by the
	/// fetcher after the stored request is retrieved. Kept off the wire and out of <see cref="RequestUri"/>
	/// (whose https validation a <c>urn:</c> value would fail) so the single-use decorator can consume it
	/// once a code or token has been issued.
	/// </summary>
	[JsonIgnore]
	[NotStored("Set by the fetcher once the stored request is read, so a stored request never has one")]
	public Uri? PushedRequestUri { get; init; }

	/// <summary>
	/// When the server last sent the end user to the page of each <c>prompt</c> value, set by the server and kept with
	/// the request it stores for that page. The page is answered by what the host wrote since: a session authenticated
	/// since then for <c>login</c>, a session signed in since then for <c>select_account</c> and <c>create</c>, and a
	/// consent given since then for <c>consent</c>. So the request coming back from a page proceeds rather than sending
	/// the end user there again, and an answer given before the page was shown never counts. <c>login</c> is stamped
	/// with every login and selection page whatever the request asks, since a session authenticated there answers its
	/// max_age too, and beside <c>select_account</c> once <c>create</c> is answered. Kept off the wire, so no client can
	/// claim it.
	/// </summary>
	[JsonIgnore]
	public IReadOnlyDictionary<string, DateTimeOffset>? Prompted { get; init; }

	/// <summary>
	/// The request URN this request was first fetched under - the one the client pushed it under (RFC 9126), or that
	/// of the first page a request sent by value was stored for - set by the server and kept with the request it
	/// stores for each page the end user is sent to. The request comes back from a page under a URN of that page's
	/// own, so this is how the first URN is consumed once a code or token is issued. Kept off the wire, so no client
	/// can claim it.
	/// </summary>
	[JsonIgnore]
	public Uri? OriginRequestUri { get; init; }

	/// <summary>
	/// Whether the client named no scope, so the scope the request carries is the default the server served it with
	/// (RFC 6749 section 3.3), set by the server and kept with the request it stores for each page. A scope the client
	/// never named is not refused at the token endpoint when narrowing to the token's resources leaves none of it.
	/// Kept off the wire, so no client can claim it. A request stored before this member existed reads false, as a
	/// scope the client named.
	/// </summary>
	[JsonIgnore]
	public bool ClientNamedNoScope { get; init; }

	/// <summary>
	/// Whether the client named no redirect URI, so the one <see cref="RedirectUri"/> carries is the single URI the
	/// client registered (OAuth 2.1 section 4.1.1), set by the server and kept with the request it stores for each page.
	/// The authorization code it is issued remembers it, so the token endpoint does not ask for a redirect URI the
	/// authorization request did not include. Kept off the wire, so no client can claim it. A request stored before
	/// this member existed reads false, as a redirect URI the client named.
	/// </summary>
	[JsonIgnore]
	public bool ClientNamedNoRedirectUri { get; init; }

	/// <summary>
	/// Specifies the resource for which the access token is requested.
	/// As defined in RFC 8707, this parameter is used to request access tokens with a specific scope for a particular
	/// resource.
	/// </summary>
	[JsonPropertyName(Parameters.Resource)]
	[JsonConverter(typeof(SingleOrArrayConverter<Uri>))]
	public Uri[]? Resources { get; set; }

	/// <summary>
	/// Client's pre-commitment to a DPoP proof-of-possession key per RFC 9449 section 10
	/// (<c>dpop_jkt</c> parameter): the base64url-encoded RFC 7638 JWK Thumbprint of the
	/// key the client will demonstrate at the token endpoint. Persisted with the
	/// authorization code so /token can reject mismatched proofs and close the
	/// authorization-code injection window.
	/// </summary>
	[JsonPropertyName(Parameters.DpopJkt)]
	public string? ProofKeyThumbprint { get; init; }

	/// <summary>
    /// Wire-level parameter names accepted at the authorization endpoint per RFC 6749 section 4.1.1,
    /// OpenID Connect Core 1.0 section 3.1.2.1, RFC 7636 (PKCE), RFC 8707 (resource indicators),
    /// and RFC 9449 section 10 (DPoP).
    /// </summary>
    public static class Parameters
    {
        /// <summary>The <c>scope</c> authorization request parameter listing requested OAuth/OIDC scopes.
        /// </summary>
        public const string Scope = "scope";

        /// <summary>The <c>claims</c> authorization request parameter carrying a structured request for
        /// specific claims to appear in the ID Token or UserInfo response.</summary>
        public const string Claims = "claims";

        /// <summary>The <c>authorization_details</c> authorization request parameter (RFC 9396 section 2)
        /// carrying a JSON array of structured authorization requirements per the RFC 9396 Rich
        /// Authorization Requests profile.</summary>
        public const string AuthorizationDetails = "authorization_details";

        /// <summary>The <c>response_type</c> authorization request parameter selecting the grant flow
        /// (e.g. <c>code</c>, <c>token</c>, <c>id_token</c> or combinations).</summary>
        public const string ResponseType = "response_type";

        /// <summary>The <c>client_id</c> authorization request parameter identifying the relying party.
        /// </summary>
        public const string ClientId = "client_id";

        /// <summary>The <c>redirect_uri</c> authorization request parameter naming the absolute URI to
        /// which the authorization response is delivered.</summary>
        public const string RedirectUri = "redirect_uri";

        /// <summary>The <c>state</c> authorization request parameter; an opaque value returned unchanged
        /// in the response for CSRF protection and correlation.</summary>
        public const string State = "state";

        /// <summary>The <c>response_mode</c> authorization request parameter selecting how the response
        /// is delivered to the redirect URI (<c>query</c>, <c>fragment</c>, <c>form_post</c>).</summary>
        public const string ResponseMode = "response_mode";

        /// <summary>The <c>nonce</c> authorization request parameter bound into the ID Token to prevent
        /// token replay.</summary>
        public const string Nonce = "nonce";

        /// <summary>The <c>display</c> authorization request parameter hinting how authentication and
        /// consent UI should be rendered.</summary>
        public const string Display = "display";

        /// <summary>The <c>prompt</c> authorization request parameter controlling re-prompting for
        /// authentication and consent.</summary>
        public const string Prompt = "prompt";

        /// <summary>The <c>max_age</c> authorization request parameter bounding the elapsed time since
        /// the last end-user authentication, in seconds.</summary>
        public const string MaxAge = "max_age";

        /// <summary>The <c>ui_locales</c> authorization request parameter listing preferred UI locales as
        /// BCP 47 tags.</summary>
        public const string UiLocales = "ui_locales";

        /// <summary>The <c>claims_locales</c> authorization request parameter listing preferred locales
        /// for localised claim values.</summary>
        public const string ClaimsLocales = "claims_locales";

        /// <summary>The <c>id_token_hint</c> authorization request parameter carrying a previously issued
        /// ID Token as a hint about the end-user.</summary>
        public const string IdTokenHint = "id_token_hint";

        /// <summary>The <c>login_hint</c> authorization request parameter suggesting the login identifier
        /// to pre-fill in the authentication UI.</summary>
        public const string LoginHint = "login_hint";

        /// <summary>The <c>acr_values</c> authorization request parameter listing requested Authentication
        /// Context Class Reference values.</summary>
        public const string AcrValues = "acr_values";

        /// <summary>The <c>code_challenge</c> PKCE parameter (RFC 7636 section 4.3) derived from the client's
        /// code verifier.</summary>
        public const string CodeChallenge = "code_challenge";

        /// <summary>The <c>code_challenge_method</c> PKCE parameter declaring how the code challenge was
        /// derived (<c>S256</c>, <c>plain</c>).</summary>
        public const string CodeChallengeMethod = "code_challenge_method";

        /// <summary>The <c>resource</c> authorization request parameter (RFC 8707) targeting a specific
        /// protected resource for the issued access token.</summary>
        public const string Resource = "resource";

        /// <summary>The <c>request</c> authorization request parameter carrying a Request Object as a
        /// JWT (OpenID Connect Core section 6.1).</summary>
        public const string Request = "request";

        /// <summary>The <c>request_uri</c> authorization request parameter referencing a Request Object
        /// hosted at an HTTPS URL (OpenID Connect Core section 6.2).</summary>
        public const string RequestUri = "request_uri";

        /// <summary>The <c>dpop_jkt</c> authorization request parameter (RFC 9449 section 10) carrying the
        /// base64url-encoded JWK Thumbprint of the DPoP key the client will demonstrate at the token
        /// endpoint.</summary>
        public const string DpopJkt = "dpop_jkt";
    }
}
