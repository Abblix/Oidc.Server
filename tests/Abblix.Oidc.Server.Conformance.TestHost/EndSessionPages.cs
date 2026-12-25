// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Utils;
using EndSessionRequest = Abblix.Oidc.Server.Model.EndSessionRequest;

namespace Abblix.Oidc.Server.Conformance.TestHost;

// The confirmation page sends the request back marked as confirmed, which is how the server learns the end user agreed.
public sealed class EndSessionPages(IOidcEndpointResolver endpointResolver)
{
    // The page to answer with, or none when the server's own response is the one to send
    public string? For(EndSessionRequest request, Result<EndSessionSuccess, OidcError> response) => response.Match(
        success => success is { PostLogoutRedirectUri: null, FrontChannelLogoutRequestUris.Count: 0 } ? SignedOutPage : null,
        error => error.Error == ErrorCodes.ConfirmationRequired ? ConfirmationPage(request) : null);

    private string ConfirmationPage(EndSessionRequest request)
    {
        var fields = new List<(string Name, string? Value)>
        {
            (EndSessionRequest.Parameters.IdTokenHint, request.IdTokenHint),
            (EndSessionRequest.Parameters.LogoutHint, request.LogoutHint),
            (EndSessionRequest.Parameters.ClientId, request.ClientId),
            (EndSessionRequest.Parameters.PostLogoutRedirectUri, request.PostLogoutRedirectUri?.OriginalString),
            (EndSessionRequest.Parameters.State, request.State),
            (EndSessionRequest.Parameters.Confirmed, "true"),
        };

        var hidden = string.Concat(fields
            .Where(field => field.Value != null)
            .Select(field =>
                $"<input type=\"hidden\" name=\"{field.Name}\" value=\"{WebUtility.HtmlEncode(field.Value)}\" />"));

        var action = WebUtility.HtmlEncode(endpointResolver.Resolve(OidcEndpoints.EndSession)!.OriginalString);
        return $"""
            <!DOCTYPE html>
            <html>
            <head><title>Sign out</title></head>
            <body>
                <h1>Sign out?</h1>
                <form method="get" action="{action}">
                    {hidden}
                    <button type="submit" id="sign-out" autofocus>Sign out</button>
                </form>
            </body>
            </html>
            """;
    }

    private const string SignedOutPage = """
        <!DOCTYPE html>
        <html>
        <head><title>Signed out</title></head>
        <body><h1>You are signed out</h1></body>
        </html>
        """;
}
