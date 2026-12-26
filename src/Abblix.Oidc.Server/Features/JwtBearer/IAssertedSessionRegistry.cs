// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Features.JwtBearer;

/// <summary>
/// Remembers the sessions JWT Bearer assertions (RFC 7523) opened, so a refresh or an exchange tells the subject a
/// trusted issuer vouches for from a user the host signed in through the same issuer.
/// </summary>
/// <remarks>
/// A session no longer remembered is taken for the host's own, and the host is asked about its user.
/// </remarks>
public interface IAssertedSessionRegistry
{
    /// <summary>
    /// Remembers the session an assertion opened, until no token derived from its grant can be presented any more.
    /// </summary>
    /// <param name="tenant">The tenant the assertion was presented at.</param>
    /// <param name="sessionId">The session, whose identifier every token derived from the grant carries.</param>
    /// <param name="clientInfo">The client the grant is for, whose token lifetimes bound the record.</param>
    Task RecordAsync(TenantDefinition tenant, string sessionId, ClientInfo clientInfo);

    /// <summary>
    /// Whether an assertion opened the session, and its issuer is still trusted.
    /// </summary>
    /// <param name="tenant">The tenant the token is presented at.</param>
    /// <param name="authSession">The session the token was issued from.</param>
    Task<bool> IsAssertedAsync(TenantDefinition tenant, AuthSession authSession);
}
