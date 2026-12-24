// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

/// <summary>
/// Arms <see cref="FailingTokenRegistry"/> to fail one write.
/// </summary>
internal sealed class OneTimeFailure
{
    public bool Armed { get; set; }

    /// <summary>The identifier whose write fails, or null for whichever comes first.</summary>
    public string? JwtId { get; set; }
}

/// <summary>
/// A token registry whose store fails to record a revocation once.
/// </summary>
internal sealed class FailingTokenRegistry(ITokenRegistry inner, OneTimeFailure failure) : ITokenRegistry
{
    public Task<JsonWebTokenStatus> GetStatusAsync(TenantDefinition tenant, string jwtId)
        => inner.GetStatusAsync(tenant, jwtId);

    public Task SetStatusAsync(
        TenantDefinition tenant, string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
    {
        if (status == JsonWebTokenStatus.Revoked && failure.Armed && (failure.JwtId ?? jwtId) == jwtId)
        {
            failure.Armed = false;
            throw new TimeoutException();
        }

        return inner.SetStatusAsync(tenant, jwtId, status, expiresAt);
    }

    public Task<bool> TrySetStatusAsync(
        TenantDefinition tenant, string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
        => inner.TrySetStatusAsync(tenant, jwtId, status, expiresAt);

    // The test server raises the fault or answers it, as the pipeline decides.
    public static async Task AssertFailsAsync(Func<Task<HttpResponseMessage>> requestAsync)
    {
        try
        {
            using var response = await requestAsync();
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        }
        catch (TimeoutException)
        {
            // Raised by the registry above
        }
    }
}
