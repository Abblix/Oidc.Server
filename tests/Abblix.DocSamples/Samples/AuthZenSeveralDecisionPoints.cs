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
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
// </ambient>
using Abblix.AuthZen;
using Abblix.AuthZen.Client;

namespace Abblix.DocSamples.Samples;

internal static class AuthZenSeveralDecisionPointsSample
{
    internal static void Configure(string[] args)
    {
        // <sample>
        var builder = WebApplication.CreateBuilder(args);

        builder.Services.AddAuthZenClient("documents", options => options.PolicyDecisionPoint = "https://documents.example.com");

        // The name is also the name of the options, so they can be filled from the container
        builder.Services.AddAuthZenClient("billing", _ => { });
        builder.Services.AddOptions<AuthZenClientOptions>("billing")
            .Configure<IConfiguration>((options, settings) => options.PolicyDecisionPoint = settings["Billing:DecisionPoint"]);

        var app = builder.Build();

        app.MapGet("/invoices/{id}", async (
            string id,
            [FromKeyedServices("billing")] IAuthZenClient client,
            CancellationToken cancellationToken) =>
        {
            var outcome = await client.EvaluateAsync(
                new AccessEvaluationRequest
                {
                    Subject = new AuthZenEntity { Type = "user", Id = "alice@example.com" },
                    Action = new AuthZenAction { Name = "can_read" },
                    Resource = new AuthZenEntity { Type = "invoice", Id = id },
                },
                cancellationToken: cancellationToken);

            return outcome is AuthZenOutcome<AuthZenDecision>.Answered { Answer.Decision: true }
                ? Results.Ok()
                : Results.StatusCode(StatusCodes.Status403Forbidden);
        });

        app.Run();
        // </sample>
    }
}
