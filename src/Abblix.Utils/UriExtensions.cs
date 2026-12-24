// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Abblix.Utils;

/// <summary>
/// Helpers for adding parameters to a URI's query or fragment and for extracting standard parts (origin, trailing
/// slash). Empty or null parameter values are dropped rather than serialized as bare keys, matching the OAuth
/// 2.0 / OpenID Connect convention for absent parameters.
/// </summary>
public static class UriExtensions
{
	/// <summary>
	/// Adds parameters to the query string of the given URI.
	/// </summary>
	/// <param name="uri">The URI to which the query parameters will be added.</param>
	/// <param name="parameters">An array of tuples containing parameter names and values.</param>
	/// <returns>A string representing the URI with added query parameters.</returns>
	public static string AddToQuery(this Uri uri, (string, string?)[] parameters)
	{
		var builder = new UriBuilder(uri);
		builder.Query.AddNotEmptyParameters(parameters);
		return builder;
	}

	/// <summary>
	/// Adds parameters to the fragment part of the given URI.
	/// </summary>
	/// <param name="uri">The URI to which the fragment parameters will be added.</param>
	/// <param name="parameters">An array of tuples containing parameter names and values.</param>
	/// <returns>A string representing the URI with added fragment parameters.</returns>
	public static string AddToFragment(this Uri uri, (string, string?)[] parameters)
	{
		var builder = new UriBuilder(uri);
		builder.Fragment.AddNotEmptyParameters(parameters);
		return builder;
	}

	/// <summary>
	/// The address in ASCII, the only text a response header carries: unchanged when it is a URI already, and otherwise
	/// as RFC 3987 section 3.1 maps it to one, with the host in Punycode and the rest percent-encoded. A host with no
	/// Punycode form is percent-encoded too, which that section allows.
	/// </summary>
	/// <param name="uri">The address, whose text a relative one has to give in ASCII itself.</param>
	/// <returns>The address as text.</returns>
	public static string ToAsciiString(this Uri uri)
	{
		if (!uri.IsAbsoluteUri || (Ascii.IsValid(uri.OriginalString) && uri.IsWellFormedOriginalString()))
			return uri.OriginalString;

		var address = uri.AbsoluteUri;
		if (!Ascii.IsValid(address) && TryGetPunycodeHost(uri, out var host))
			address = new System.UriBuilder(address) { Host = host }.Uri.AbsoluteUri;

		return string.Concat(
			address.EnumerateRunes().Select(rune => rune.IsAscii ? rune.ToString() : Uri.EscapeDataString(rune.ToString())));
	}

	/// <summary>
	/// The host of an address in ASCII, with an internationalized name in Punycode (RFC 5891).
	/// </summary>
	/// <param name="uri">The absolute address.</param>
	/// <param name="host">The host, without the brackets of an IPv6 literal.</param>
	/// <returns>False when the address has no host, or one with no such form, so no request can be sent to it.</returns>
	public static bool TryGetPunycodeHost(this Uri uri, [NotNullWhen(true)] out string? host)
	{
		try
		{
			// The platform either throws on a name with no such form or gives it back as it was
			host = uri.IdnHost;
		}
		catch (UriFormatException)
		{
			host = null;
		}

		// What the platform gives may hold a space or a percent sign, which no host name does
		if (host is not null && Ascii.IsValid(host) && Uri.CheckHostName(host) != UriHostNameType.Unknown)
			return true;

		host = null;
		return false;
	}

	/// <summary>
	/// Adds non-empty parameters to a ParametersBuilder instance.
	/// </summary>
	/// <param name="builder">The ParametersBuilder to which the parameters will be added.</param>
	/// <param name="parameters">An array of tuples containing parameter names and values.</param>
	private static void AddNotEmptyParameters(this ParametersBuilder builder, (string, string?)[] parameters)
	{
		foreach (var (name, value) in parameters)
		{
			if (value.HasValue())
			{
				builder[name] = value;
			}
		}
	}

	/// <summary>
	/// Retrieves the origin (scheme, host, and optionally port) of the given URI.
	/// </summary>
	/// <param name="uri">The URI from which the origin will be extracted.</param>
	/// <returns>A string representing the origin of the URI.</returns>
	public static string GetOrigin(this Uri uri)
	{
		var originComponents = UriComponents.Scheme | UriComponents.Host;

		if (!uri.IsDefaultPort)
		{
			originComponents |= UriComponents.Port;
		}

		return uri.GetComponents(originComponents, UriFormat.Unescaped);
	}

	/// <summary>
	/// <paramref name="uri"/>'s path, exactly as resolved and still escaped, on the scheme, host and port of
	/// <paramref name="authority"/>, whose own path is not used.
	/// </summary>
	/// <remarks>
	/// Joined as text rather than resolved as a reference: a resolved path opening with an empty segment is a
	/// network-path reference to RFC 3986 section 4.2 and would name a host.
	/// </remarks>
	/// <param name="uri">The absolute URI whose path is kept.</param>
	/// <param name="authority">The absolute URI whose scheme, host and port the result takes.</param>
	public static Uri OnAuthorityOf(this Uri uri, Uri authority)
		=> new(authority.GetLeftPart(UriPartial.Authority) + uri.AbsolutePath);

	/// <summary>
	/// Appends a trailing slash to a URI string if it does not already end with one.
	/// </summary>
	/// <param name="uri">The URI string to which a trailing slash will be appended.</param>
	/// <returns>A string representing the URI with a trailing slash.</returns>
	public static string AppendTrailingSlash(this string uri) => uri.EndsWith('/') ? uri : uri + "/";
}
