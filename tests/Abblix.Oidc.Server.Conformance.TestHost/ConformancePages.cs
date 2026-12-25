// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using UriBuilder = Abblix.Utils.UriBuilder;

namespace Abblix.Oidc.Server.Conformance.TestHost;

public static class ConformancePages
{
    public static void MapConformancePages(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/login", async (
                string request_uri,
                IAuthorizationRequestStorage pendingRequests,
                IClientInfoProvider clients) =>
            Results.Content(
                LoginPage.Render(request_uri, error: null, await PendingClientAsync(request_uri, pendingRequests, clients)),
                "text/html"));

        // The operator's part of the suite's key rotation module, called by the run script between the module's two
        // reads of the published key set; this host is reachable only on the suite's network
        endpoints.MapPost("/conformance/rotate-keys", () =>
        {
            RotatingSigningKeys.Rotate();
            return Results.NoContent();
        });

        endpoints.MapPost("/login", async ([AsParameters] LoginForm form, [AsParameters] LoginServices services) =>
            {
                if (!services.ConformanceUser.Matches(form.Email, form.Password))
                {
                    var client = await PendingClientAsync(form.RequestUri, services.PendingRequests, services.Clients);
                    return Results.Content(
                        LoginPage.Render(form.RequestUri, "Invalid email or password", client), "text/html");
                }

                // The server keeps only sessions at a requested level, so a sign-in recording none would be sent
                // straight back here. The one factor, a password, is taken as the first level the client named.
                var pending = await services.PendingRequests.TryGetAsync(new Uri(form.RequestUri));
                var sessionId = services.SessionIdGenerator.GenerateSessionId();

                switch (form.Action)
                {
                    case "allow":
                        break;

                    // Refusing still takes the user's sign-in: the server asks for consent only of a signed-in user,
                    // and a consent granting nothing is how the refusal reaches the client
                    case "deny":
                        RefusedAuthorizations.RefuseIn(sessionId);
                        break;

                    default:
                        return Results.BadRequest("The action is neither allow nor deny");
                }

                await services.AuthService.SignInAsync(new AuthSession(
                    ConformanceUser.Subject,
                    sessionId,
                    services.TimeProvider.GetUtcNow(),
                    CookieAuthenticationDefaults.AuthenticationScheme)
                {
                    AuthContextClassRef = pending?.AcrValues?.FirstOrDefault(),
                });

                var authorizeUrl = new UriBuilder(services.EndpointResolver.Resolve(OidcEndpoints.Authorize)!)
                    { Query = { [AuthorizationRequest.Parameters.RequestUri] = form.RequestUri } };
                return Results.Redirect(authorizeUrl);
            })
            // The single-use request_uri the form carries already binds the post to the pending authorization request
            .DisableAntiforgery();
    }

    // The client the pending authorization request is for, whose name, logo, policy and terms the login page shows
    private static async Task<ClientInfo?> PendingClientAsync(
        string requestUri,
        IAuthorizationRequestStorage pendingRequests,
        IClientInfoProvider clients)
    {
        var pending = await pendingRequests.TryGetAsync(new Uri(requestUri));
        return pending?.ClientId is { } clientId ? await clients.TryFindClientAsync(clientId) : null;
    }
}
