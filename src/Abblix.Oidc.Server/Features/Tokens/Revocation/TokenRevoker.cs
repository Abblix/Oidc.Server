// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens.Revocation;

/// <summary>
/// Records a revocation as a cutoff against the principal, which is one write however many tokens it
/// invalidates.
/// </summary>
/// <param name="cutoffRegistry">Where the cutoff is kept.</param>
/// <param name="logger">Records each cutoff requested, which is the only trace a revocation leaves.</param>
/// <param name="options">Supplies how long a cutoff is retained.</param>
/// <param name="clock">Supplies the current moment when the caller names none.</param>
public partial class TokenRevoker(
    ILogger<TokenRevoker> logger,
    IRevocationCutoffRegistry cutoffRegistry,
    IOptions<OidcOptions> options,
    TimeProvider clock) : ITokenRevoker
{
    /// <inheritdoc />
    public Task RevokeSubjectAsync(
        TenantDefinition tenant,
        string subject, DateTimeOffset? before = null, CancellationToken cancellationToken = default)
        => RevokeAsync(tenant, RevocationScope.Subject, subject, before, cancellationToken);

    /// <inheritdoc />
    public Task RevokeSessionAsync(
        TenantDefinition tenant,
        string sessionId, DateTimeOffset? before = null, CancellationToken cancellationToken = default)
        => RevokeAsync(tenant, RevocationScope.Session, sessionId, before, cancellationToken);

    /// <inheritdoc />
    public Task RevokeSubjectAtClientAsync(
        TenantDefinition tenant,
        string subject,
        string clientId,
        DateTimeOffset? before = null,
        CancellationToken cancellationToken = default)
        => RevokeAsync(
            tenant,
            RevocationScope.ClientSubject,
            RevocationPrincipal.ClientSubject(clientId, subject),
            before,
            cancellationToken);

    private Task RevokeAsync(
        TenantDefinition tenant,
        RevocationScope scope, string principal, DateTimeOffset? before, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var cutoff = before ?? now;

        // Retention counts from the later of now and the cutoff: a past cutoff covers live tokens, and a future one
        // would otherwise lose its record before it applies.
        var expiresAt = (cutoff > now ? cutoff : now) + options.Value.RevocationCutoffRetention;

        LogCutoffRecorded(scope, cutoff, expiresAt);

        return cutoffRegistry.SetCutoffAsync(tenant, scope, principal, cutoff, expiresAt, cancellationToken);
    }
}
