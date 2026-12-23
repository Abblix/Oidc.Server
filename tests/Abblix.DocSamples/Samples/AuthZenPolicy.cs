// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

// <ambient>
// </ambient>
using Abblix.AuthZen;
using Abblix.AuthZen.Server;

namespace Abblix.DocSamples.Samples;

// <sample>
public sealed class DocumentPolicy : IPolicyDecisionPoint, IResourceSearch, IActionSearch
{
    public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(
            question.Resource.Type == "document" ? null : new PdpRefusal(400, "Only documents are decided here."));

    public Task<AuthZenDecision> EvaluateAsync(
        AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
        => Task.FromResult(new AuthZenDecision { Decision = action.Name == "can_read" });

    public ValueTask<PdpRefusal?> ScreenAsync(ResourceSearchQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(null);

    public Task<ResourceSearchAnswer> SearchAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ResourceSearchAnswer(
            question.ResourceType == "document" ? [new AuthZenEntity { Type = "document", Id = "1" }] : [],
            Context: null));

    public ValueTask<PdpRefusal?> ScreenAsync(ActionSearchQuestion question, CancellationToken cancellationToken)
        => ValueTask.FromResult<PdpRefusal?>(null);

    public Task<ActionSearchAnswer> SearchAsync(ActionSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ActionSearchAnswer([new AuthZenAction { Name = "can_read" }], Context: null));
}
// </sample>
