// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Consents;

/// <summary>
/// The host's consents answer <c>prompt=consent</c> only when given on the consent page of that request, or
/// without the end user.
/// </summary>
public class PromptConsentDecoratorTests
{
    private static readonly DateTimeOffset PageShownAt = new(2025, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly AuthSession Session = new("user", "session", PageShownAt, "local");

    /// <summary>
    /// The seconds are those from the consent page to the consent, or null where the page or the moment is missing.
    /// </summary>
    [Theory]
    [InlineData(null, true, null, false, true)]
    [InlineData(Prompts.Login, true, null, false, true)]
    [InlineData(Prompts.Consent, true, 0, false, true)]
    [InlineData(Prompts.Consent, true, 30, false, true)]
    [InlineData(Prompts.Consent, true, -1, false, false)]
    [InlineData(Prompts.Consent, true, null, false, false)]
    [InlineData(Prompts.Consent, false, 30, false, false)]
    [InlineData(Prompts.Consent, false, null, true, true)]
    [InlineData(Prompts.Consent, true, null, true, true)]
    public async Task TheHostsConsents_AreUsed_OnlyWhenTheyAnswerThePrompt(
        string? prompt, bool pageShown, int? givenAfterSeconds, bool withoutEndUser, bool used)
    {
        var request = CreateRequest(prompt, pageShown);
        var recorded = new UserConsents
        {
            Granted = new(request.Scope, request.Resources),
            GivenAt = givenAfterSeconds is { } seconds ? PageShownAt.AddSeconds(seconds) : null,
            GivenWithoutEndUser = withoutEndUser,
        };
        var inner = new Mock<IUserConsentsProvider>();
        inner.Setup(p => p.GetUserConsentsAsync(request, Session)).ReturnsAsync(recorded);

        var consents = await new PromptConsentDecorator(inner.Object).GetUserConsentsAsync(request, Session);

        if (used)
        {
            Assert.Same(recorded, consents);
            return;
        }

        Assert.Empty(consents.Granted.Scopes);
        Assert.Equal(request.Scope, consents.Pending.Scopes);
    }

    private static ValidAuthorizationRequest CreateRequest(string? prompt, bool pageShown) => new(
        new AuthorizationValidationContext(new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            Prompt = prompt,
            Prompted = pageShown
                ? new Dictionary<string, DateTimeOffset> { [Prompts.Consent] = PageShownAt }
                : null,
        })
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
            ResponseMode = ResponseModes.Query,
            Scope = [new ScopeDefinition(Scopes.OpenId)],
            Resources = [],
        });
}
