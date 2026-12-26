// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Microsoft.AspNetCore.Mvc;
using CookieOptions = Microsoft.AspNetCore.Http.CookieOptions;

namespace Abblix.Oidc.Server.Mvc.ActionResults;

/// <summary>
/// Composable post-processing helpers for <see cref="ActionResult"/> instances returned from OIDC controllers.
/// Each extension wraps the original result so it still executes its own pipeline, while attaching headers,
/// cookies, or formatting OAuth errors as RFC-compliant HTTP responses.
/// </summary>
public static class ActionResultExtensions
{
	/// <summary>
	/// Decorates an <see cref="ActionResult"/> to append a cookie to the response.
	/// </summary>
	/// <param name="innerResult">The <see cref="ActionResult"/> to decorate.</param>
	/// <param name="name">The name of the cookie to append.</param>
	/// <param name="value">The value of the cookie.</param>
	/// <param name="options">The <see cref="CookieOptions"/> to configure the cookie.</param>
	/// <returns>A decorated <see cref="ActionResult"/> that appends the specified cookie.</returns>
	public static ActionResult WithAppendCookie(this ActionResult innerResult, string name, string value, CookieOptions options)
		=> ActionResultFactory.Instance.WithAppendCookie(innerResult, name, value, options);

	/// <summary>
	/// Decorates an <see cref="ActionResult"/> to delete a cookie from the response.
	/// </summary>
	/// <param name="innerResult">The <see cref="ActionResult"/> to decorate.</param>
	/// <param name="name">The name of the cookie to delete.</param>
	/// <param name="options">The <see cref="CookieOptions"/> to configure the deletion of the cookie.</param>
	/// <returns>A decorated <see cref="ActionResult"/> that deletes the specified cookie.</returns>
	public static ActionResult WithDeleteCookie(this ActionResult innerResult, string name, CookieOptions options)
		=> ActionResultFactory.Instance.WithDeleteCookie(innerResult, name, options);

	/// <summary>
	/// Decorates an <see cref="ActionResult"/> to append a header to the response.
	/// </summary>
	/// <param name="innerResult">The <see cref="ActionResult"/> to decorate.</param>
	/// <param name="name">The name of the header to append.</param>
	/// <param name="value">The value of the header.</param>
	/// <returns>A decorated <see cref="ActionResult"/> that appends the specified header.</returns>
	public static ActionResult WithHeader(this ActionResult innerResult, string name, string value)
		=> ActionResultFactory.Instance.WithHeader(innerResult, name, value);

	/// <summary>
	/// Decorates a self-rendered HTML result (the form_post auto-submit page) with the anti-framing headers so it
	/// can never be embedded in another origin's frame (clickjacking defense, RFC 9700 Section 4.16). The check_session
	/// page cannot use this path: its CSP carries a per-request nonce generated inside the result, so it sets the
	/// header itself.
	/// </summary>
	/// <param name="innerResult">The HTML-producing <see cref="ActionResult"/> to protect.</param>
	/// <returns>A decorated <see cref="ActionResult"/> that emits the anti-framing headers.</returns>
	public static ActionResult WithAntiFramingHeaders(this ActionResult innerResult)
		=> ActionResultFactory.Instance.WithAntiFramingHeaders(innerResult);

	/// <summary>
	/// Decorates an <see cref="ActionResult"/> to append each value as a separate header line.
	/// Use when the wire form expects multiple header lines under the same name (e.g. RFC 9449
	/// section 7.1 dual <c>WWW-Authenticate</c> emission for DPoP and Bearer); plain
	/// <see cref="WithHeader"/> overwrites instead of appending.
	/// </summary>
	public static ActionResult WithAppendHeader(
		this ActionResult innerResult,
		string name,
		IEnumerable<string> values)
		=> ActionResultFactory.Instance.WithAppendHeader(innerResult, name, values);

	/// <summary>
	/// Formats an <see cref="OidcError"/> as an appropriate HTTP error response per RFC 6750 Section 3.
	/// Bearer token errors (<c>invalid_token</c>) return HTTP 401 with only a <c>WWW-Authenticate</c> header
	/// and no response body. Scope errors (<c>insufficient_scope</c>) return HTTP 403 with the header.
	/// Client authentication failures (<c>invalid_client</c>) return HTTP 401 with a Basic challenge where one is
	/// owed (OAuth 2.1 section 3.2.4), and the fallback status without one otherwise,
	/// and the JSON error body per RFC 6749 Section 5.2.
	/// <c>invalid_request</c> returns HTTP 400 with the JSON body whatever the fallback (RFC 6749 Section 5.2,
	/// RFC 6750 Section 3.1), and a <see cref="BearerRequestError"/> adds a Bearer challenge carrying it. All other
	/// errors use the specified fallback status code with a JSON body.
	/// </summary>
	/// <param name="error">The OIDC error to format.</param>
	/// <param name="fallbackStatusCode">The HTTP status code to use for non-token errors.</param>
	/// <param name="realm">Optional realm value identifying the protection space (typically the issuer URI).</param>
	/// <returns>An <see cref="ActionResult"/> with the appropriate status code and headers.</returns>
	public static ActionResult Format(this OidcError error, int fallbackStatusCode, string? realm = null)
		=> ActionResultFactory.Instance.Format(error, fallbackStatusCode, realm);

	/// <summary>
	/// Formats an <see cref="OidcError"/> as an HTTP error response that advertises the DPoP
	/// scheme (RFC 9449 section 7.1) on the <c>WWW-Authenticate</c> header, optionally alongside the
	/// Bearer scheme. <see cref="UseDPoPNonceError"/> additionally emits the <c>DPoP-Nonce</c>
	/// response header so the client can echo the freshly issued nonce on retry.
	/// </summary>
	public static ActionResult Format(
		this OidcError error,
		int fallbackStatusCode,
		string? realm,
		IEnumerable<string> dpopAlgs,
		bool advertiseBearer)
		=> ActionResultFactory.Instance.Format(error, fallbackStatusCode, realm, dpopAlgs, advertiseBearer);
}
