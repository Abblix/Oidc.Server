// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

// <ambient>
// </ambient>
using System.Net.Http.Headers;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;

namespace Abblix.DocSamples.Samples;

// <sample>
public sealed class DocumentAccess(IAuthZenClient client)
{
    public async Task<bool> CanReadAsync(string userToken, string documentId, CancellationToken cancellationToken)
    {
        var outcome = await client.EvaluateAsync(
            new AccessEvaluationRequest
            {
                Subject = new AuthZenEntity { Type = "user", Id = "alice@example.com" },
                Action = new AuthZenAction { Name = "can_read" },
                Resource = new AuthZenEntity { Type = "document", Id = documentId },
            },
            new AuthZenCallOptions { Authorization = new AuthenticationHeaderValue("Bearer", userToken) },
            cancellationToken);

        return outcome is AuthZenOutcome<AuthZenDecision>.Answered { Answer.Decision: true };
    }
}
// </sample>
