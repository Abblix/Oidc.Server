// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// Written by hand: a mock intercepts the interface and not the default body of ApplyGrantedAsync, so a strict mock's
// failure on it would read as a defect in the code under test
internal sealed class StubAuthorizationDetailsPolicy : IAuthorizationDetailsPolicy
{
    public static StubAuthorizationDetailsPolicy Accepting => new();

    public static StubAuthorizationDetailsPolicy Refusing(string reason) => new() { _refusal = reason };

    // Caps rather than refuses: the authorization endpoint honors that, but a grant approved out of band cannot be
    // rewritten, so at redemption it has to become a refusal
    public static StubAuthorizationDetailsPolicy Capping(string member, string value) =>
        new() { _cap = (member, value) };

    // Removes every entry, a shape the contract forbids but a host can produce, which reads as "nothing to forward"
    public static StubAuthorizationDetailsPolicy Emptying => new() { _empty = true };

    // Removes from the array it was handed, as every narrowing validator here edits, so it is the likelier shape
    public static StubAuthorizationDetailsPolicy ClearingInPlace => new() { _empty = true, _clear = true };

    // Gives up once its token is canceled, as a host's validator making a remote call is entitled to
    public static StubAuthorizationDetailsPolicy HonouringCancellation => new() { _honourCancellation = true };

    // Throws from the granted-phase question, as a validator does on an entry no end user could have produced
    public static StubAuthorizationDetailsPolicy Throwing(string reason) => new() { _fault = reason };

    private string? _refusal;
    private string? _fault;
    private bool _honourCancellation;
    private (string Member, string Value)? _cap;
    private bool _empty;
    private bool _clear;

    public JsonArray? LastSeen { get; private set; }

    public int GrantedCalls { get; private set; }

    public JsonArray? LastRequested { get; private set; }

    public Task<Result<JsonArray, OidcError>> ApplyAsync(
        TenantDefinition tenant,
        JsonArray? raw,
        ClientInfo client,
        CancellationToken token)
    {
        LastSeen = raw;

        // Asked at a tenant other than the one the tests serve, it refuses, so a caller handing it the wrong tenant
        // fails the test that drives it
        if (tenant.Id != SingleIssuer.Tenant.Id)
        {
            return Task.FromResult<Result<JsonArray, OidcError>>(
                new OidcError(ErrorCodes.InvalidAuthorizationDetails, "asked at a tenant the test does not serve"));
        }

        if (_refusal is null)
        {
            if (_cap is { } cap && raw is not null)
            {
                foreach (var entry in raw.OfType<JsonObject>())
                    entry[cap.Member] = cap.Value;
            }

            if (_clear)
                raw?.Clear();

            return Task.FromResult<Result<JsonArray, OidcError>>(
                _empty ? new JsonArray() : raw ?? new JsonArray());
        }

        return Task.FromResult<Result<JsonArray, OidcError>>(
            new OidcError(ErrorCodes.InvalidAuthorizationDetails, _refusal));
    }

    public Task<Result<JsonArray, OidcError>> ApplyGrantedAsync(
        TenantDefinition tenant,
        JsonArray? granted,
        JsonArray? requested,
        ClientInfo client,
        CancellationToken token)
    {
        GrantedCalls++;
        LastRequested = requested;
        if (_fault is not null)
            throw new InvalidOperationException(_fault);

        if (_honourCancellation)
            token.ThrowIfCancellationRequested();

        return ApplyAsync(tenant, granted, client, token);
    }
}
