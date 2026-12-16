// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Diagnostics.CodeAnalysis;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.CheckSession.Interfaces;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.MinimalApi.Features.SessionManagement;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using Xunit;

namespace Abblix.Oidc.Server.MinimalApi.UnitTests;

// The cookie is written while the result executes, so a test inspecting the result object sees nothing.
public class EndSessionResponseFormatterDecoratorTests
{
    private const string CookieName = "Abblix.SessionId";

    private static readonly TenantDefinition Served = new() { Id = "acme", Issuer = new Uri("https://auth.example.com/acme") };

    private readonly EndSessionResponseFormatterDecorator _decorator =
        new(new AlwaysNoContent(), new ServingTheCookie(), new ServedBy(Served));

    private sealed class ServedBy(TenantDefinition tenant) : ITenantAccessor
    {
        public TenantContext Current { get; } = new() { Tenant = tenant };
    }

    // Serving the check-session cookie is what makes the decorator do anything.
    private sealed class ServingTheCookie : ISessionManagementService
    {
        public bool Enabled => true;

        public Cookie GetSessionCookie(
            TenantDefinition tenant, Abblix.Oidc.Server.Features.UserAuthentication.SessionPersistence persistence)
            => new($"{CookieName}.{tenant.Id}", new Abblix.Oidc.Server.Common.CookieOptions());

        // The rest of the seam belongs to the check-session endpoint, which this decorator never reaches.
        public string GetSessionState(AuthorizationRequest request, string sessionId)
            => throw new NotSupportedException();

        public Task<CheckSessionResponse> GetCheckSessionResponseAsync(TenantDefinition tenant)
            => throw new NotSupportedException();
    }

    // Says nothing of its own, so the cookie is the only thing under test.
    private sealed class AlwaysNoContent : IEndSessionResponseFormatter<IResult>
    {
        [SuppressMessage("Minor Code Smell", "S2325",
            Justification = "Implements IEndSessionResponseFormatter<IResult>; the analyser reads the file without building it.")]
        [SuppressMessage("Major Code Smell", "S1172",
            Justification = "The parameters belong to the interface; this formatter answers the same way whatever it is given.")]
        public Task<IResult> FormatResponseAsync(
            EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
            => Task.FromResult(Results.NoContent());
    }

    private async Task<bool> ClearsTheCookieAsync(Result<IEndSessionResponse, OidcError> response)
    {
        var result = await _decorator.FormatResponseAsync(new EndSessionRequest(), response);
        var executed = await HttpResultRunner.RunAsync(result);

        return executed.Headers.TryGetValue(HeaderNames.SetCookie, out var cookies) &&
               cookies.ToString().Contains($"{CookieName}.{Served.Id}");
    }

    // Clearing the cookie a client's own page watches is how that page learns the session is over.
    [Fact]
    public async Task ASessionThatEnded_ClearsTheCookie()
    {
        Assert.True(await ClearsTheCookieAsync(
            new EndSessionSuccess(PostLogoutRedirectUri: null, FrontChannelLogoutRequestUris: [])));
    }

    // Clearing it on a mere question to the end user would tell watching clients the session is over while it
    // is still live and the user may yet decline.
    [Fact]
    public async Task AQuestionForTheEndUser_LeavesTheCookieAlone()
    {
        Assert.False(await ClearsTheCookieAsync(new ConfirmationRequired("the-value-that-asks")));
    }

    [Fact]
    public async Task ARefusal_LeavesTheCookieAlone()
    {
        Assert.False(await ClearsTheCookieAsync(
            new OidcError(Abblix.Oidc.ErrorCodes.InvalidRequest, "no")));
    }
}
