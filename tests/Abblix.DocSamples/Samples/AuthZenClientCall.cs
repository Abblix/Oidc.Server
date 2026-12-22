// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

// <ambient>
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
// </ambient>
using Abblix.AuthZen;
using Abblix.AuthZen.Client;

namespace Abblix.DocSamples.Samples;

internal static class AuthZenClientCallSample
{
    internal static void Configure(string[] args)
    {
        // <sample>
        var builder = WebApplication.CreateBuilder(args);

        // Your own handler, adding the credentials the decision point expects
        builder.Services.AddTransient<AccessTokenHandler>();
        builder.Services.AddAuthZenClient(options => options.PolicyDecisionPoint = "https://pdp.example.com")
            .AddHttpMessageHandler<AccessTokenHandler>();

        var app = builder.Build();

        app.MapGet("/documents/{id}", async (string id, IAuthZenClient client, CancellationToken cancellationToken) =>
        {
            var outcome = await client.EvaluateAsync(
                new AccessEvaluationRequest
                {
                    Subject = new AuthZenEntity { Type = "user", Id = "alice@example.com" },
                    Action = new AuthZenAction { Name = "can_read" },
                    Resource = new AuthZenEntity { Type = "document", Id = id },
                },
                cancellationToken: cancellationToken);

            return outcome is AuthZenOutcome<AuthZenDecision>.Answered { Answer.Decision: true }
                ? Results.Ok()
                : Results.StatusCode(StatusCodes.Status403Forbidden);
        });

        app.Run();
        // </sample>
    }

    // The reader writes this one
    private sealed class AccessTokenHandler : DelegatingHandler;
}
