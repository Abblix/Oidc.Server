// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;
using System.Xml;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// The page of the OAuth 2.0 Form Post Response Mode
/// (see https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html): a form whose hidden inputs carry the
/// parameters, submitted on load, with a manual submit button when scripting is disabled.
/// </summary>
internal static class FormPostPage
{
    /// <summary>
    /// Writes the page to the response body.
    /// </summary>
    /// <param name="body">The stream the page is written to.</param>
    /// <param name="encoding">The encoding of the page.</param>
    /// <param name="action">The address the form is submitted to.</param>
    /// <param name="parameters">The collection of parameters to include in the form.</param>
    public static async Task WriteAsync(
        Stream body, Encoding encoding, Uri action, IEnumerable<(string name, string? value)> parameters)
    {
        // The page is HTML: a character XML forbids, such as U+0001, is written as a character reference
        var settings = new XmlWriterSettings { Async = true, Encoding = encoding, CheckCharacters = false };
        await using var writer = XmlWriter.Create(body, settings);

        await WriteHtmlAsync(writer, action, parameters);
    }

    /// <summary>
    /// Asynchronously writes the HTML form elements using the provided <see cref="XmlWriter"/>.
    /// The form is auto-submitted using JavaScript when loaded in the browser.
    /// </summary>
    /// <param name="writer">The XML writer to write the HTML content.</param>
    /// <param name="action">The address the form is submitted to.</param>
    /// <param name="parameters">The collection of parameters to include in the form.</param>
    /// <returns>A task that represents the asynchronous write operation.</returns>
    private static async Task WriteHtmlAsync(
        XmlWriter writer, Uri action, IEnumerable<(string name, string? value)> parameters)
    {
        await writer.WriteDocTypeAsync("html", null, null, null);
        writer.WriteStartElement("html");
        await WriteHeadAsync(writer);
        await WriteBodyAsync(writer, action, parameters);
        await writer.WriteEndElementAsync();
    }

    /// <summary>
    /// Asynchronously writes the HTML head element.
    /// </summary>
    /// <param name="writer">The XML writer to write the HTML content.</param>
    /// <returns>A task that represents the asynchronous write operation.</returns>
    private static async Task WriteHeadAsync(XmlWriter writer)
    {
        writer.WriteStartElement("head");
        writer.WriteElementString("title", "Working...");
        await writer.WriteEndElementAsync();
    }

    /// <summary>
    /// Asynchronously writes the HTML body element with auto-submit form.
    /// </summary>
    /// <param name="writer">The XML writer to write the HTML content.</param>
    /// <param name="action">The address the form is submitted to.</param>
    /// <param name="parameters">The collection of parameters to include in the form.</param>
    /// <returns>A task that represents the asynchronous write operation.</returns>
    private static async Task WriteBodyAsync(
        XmlWriter writer, Uri action, IEnumerable<(string name, string? value)> parameters)
    {
        writer.WriteStartElement("body");
        writer.WriteAttributeString("onload", "javascript:document.forms[0].submit()");
        await WriteFormAsync(writer, action, parameters);
        await writer.WriteEndElementAsync();
    }

    /// <summary>
    /// Asynchronously writes the HTML form element with hidden inputs.
    /// </summary>
    /// <param name="writer">The XML writer to write the HTML content.</param>
    /// <param name="action">The address the form is submitted to.</param>
    /// <param name="parameters">The collection of parameters to include in the form.</param>
    /// <returns>A task that represents the asynchronous write operation.</returns>
    private static async Task WriteFormAsync(
        XmlWriter writer, Uri action, IEnumerable<(string name, string? value)> parameters)
    {
        writer.WriteStartElement("form");
        writer.WriteAttributeString("method", "POST");
        writer.WriteAttributeString("action", action.OriginalString);
        await WriteHiddenInputsAsync(writer, parameters);
        await WriteNoScriptAsync(writer);
        await writer.WriteEndElementAsync();
    }

    /// <summary>
    /// Asynchronously writes hidden input elements for form parameters.
    /// </summary>
    /// <param name="writer">The XML writer to write the HTML content.</param>
    /// <param name="parameters">The collection of parameters to include in the form.</param>
    /// <returns>A task that represents the asynchronous write operation.</returns>
    private static async Task WriteHiddenInputsAsync(XmlWriter writer, IEnumerable<(string name, string? value)> parameters)
    {
        foreach (var (name, value) in parameters)
        {
            if (string.IsNullOrEmpty(value))
                continue;

            writer.WriteStartElement("input");
            writer.WriteAttributeString("type", "hidden");
            writer.WriteAttributeString("name", name);
            writer.WriteAttributeString("value", value);
            await writer.WriteEndElementAsync();
        }
    }

    /// <summary>
    /// Asynchronously writes the noscript fallback element with submit button.
    /// </summary>
    /// <param name="writer">The XML writer to write the HTML content.</param>
    /// <returns>A task that represents the asynchronous write operation.</returns>
    private static async Task WriteNoScriptAsync(XmlWriter writer)
    {
        writer.WriteStartElement("noscript");
        writer.WriteElementString("p", "JavaScript is disabled. Click Submit to continue.");
        writer.WriteStartElement("input");
        writer.WriteAttributeString("type", "submit");
        writer.WriteAttributeString("value", "Submit");
        await writer.WriteEndElementAsync();
        await writer.WriteEndElementAsync();
    }
}
