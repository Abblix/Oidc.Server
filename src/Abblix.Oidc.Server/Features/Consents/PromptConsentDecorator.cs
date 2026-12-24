// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Features.Consents;

/// <summary>
/// Honors the OpenID Connect Core 1.0 section 3.1.2.1 <c>prompt=consent</c> parameter: the host's consents answer it
/// only when the end user gave them on this request's consent page.
/// </summary>
/// <param name="inner">The host's consents.</param>
public class PromptConsentDecorator(IUserConsentsProvider inner) : IUserConsentsProvider
{
    /// <summary>
    /// The consents the request proceeds with, as its <c>prompt=consent</c> leaves them.
    /// </summary>
    /// <param name="request">The validated authorization request whose <c>prompt</c> parameter drives the decision.</param>
    /// <param name="authSession">The current authentication session forwarded to the inner provider.</param>
    public async Task<UserConsents> GetUserConsentsAsync(ValidAuthorizationRequest request, AuthSession authSession)
        => ConsentAskedOf(request, await inner.GetUserConsentsAsync(request, authSession));

    /// <summary>
    /// The host's consents, or everything the request asks for pending while it asks for consent (OIDC Core section
    /// 3.1.2.1, <c>prompt=consent</c>) and the end user has not given it on this request's consent page, as
    /// <see cref="UserConsents.GivenAt"/> tells.
    /// </summary>
    /// <remarks>
    /// A consent the host records no moment for never answers the prompt, unless it is given without the end user,
    /// which no consent page could change.
    /// </remarks>
    private static UserConsents ConsentAskedOf(ValidAuthorizationRequest request, UserConsents consents)
    {
        if (!PromptPages.Asks(request.Model, Prompts.Consent) ||
            consents.GivenWithoutEndUser ||
            PromptPages.AnsweredBy(request.Model, Prompts.Consent, consents.GivenAt))
        {
            return consents;
        }

        return new UserConsents
        {
            Pending = new(request.Scope, request.Resources)
            {
                AuthorizationDetails = request.AuthorizationDetails,
            },
            GivenAt = consents.GivenAt,
        };
    }
}
