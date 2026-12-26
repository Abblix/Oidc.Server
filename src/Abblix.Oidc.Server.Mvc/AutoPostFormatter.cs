// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Mime;
using System.Text;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.AspNetCore.Mvc.Formatters;

namespace Abblix.Oidc.Server.Mvc;

/// <summary>
/// Output formatter that produces a self-submitting HTML form, used to deliver authorization-response
/// parameters to a client redirect URI as POST body fields.
/// Implements the OAuth 2.0 Form Post Response Mode
/// (see https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html), where the user agent
/// auto-submits the form on load via JavaScript and falls back to a manual submit button when scripting is disabled.
/// Produces text/html (UTF-8); each public field/property of the response object becomes a hidden input.
/// </summary>
public class AutoPostFormatter : TextOutputFormatter
{
	/// <summary>
	/// Initializes a new instance of the <see cref="AutoPostFormatter"/> class.
	/// </summary>
	/// <param name="parametersProvider">Provider to retrieve the parameters for the form.</param>
	/// <param name="action">The URI where the form will be submitted.</param>
	public AutoPostFormatter(IParametersProvider parametersProvider, Uri action)
	{
		_parametersProvider = parametersProvider;
		_action = action;
		
		SupportedMediaTypes.Add(MediaTypeNames.Text.Html);
		SupportedEncodings.Add(Encoding.UTF8);
	}

	private readonly IParametersProvider _parametersProvider;
	private readonly Uri _action;

	/// <summary>
	/// Writes the HTML content to the response body asynchronously.
	/// This method overrides the base class implementation to write an HTML form with the specified parameters.
	/// </summary>
	/// <param name="context">The context for the output formatter.</param>
	/// <param name="selectedEncoding">The encoding to use for the response.</param>
	/// <returns>A task that represents the asynchronous write operation.</returns>
	public override Task WriteResponseBodyAsync(OutputFormatterWriteContext context, Encoding selectedEncoding)
		=> context.Object is { } payload
			? FormPostPage.WriteAsync(
				context.HttpContext.Response.Body, selectedEncoding, _action, _parametersProvider.GetParameters(payload))
			: Task.CompletedTask;
}
