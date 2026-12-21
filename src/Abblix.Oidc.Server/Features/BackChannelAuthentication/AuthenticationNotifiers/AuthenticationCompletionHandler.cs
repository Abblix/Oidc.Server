// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using System.Diagnostics.CodeAnalysis;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;

using Abblix.Oidc.Server.Features.RichAuthorizationRequests;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;

/// <summary>
/// Abstract base class for CIBA authentication completion handlers.
/// Provides common functionality for validation, status management, and delivery orchestration.
/// Derived classes implement specific token delivery modes (poll, ping, push) per CIBA specification.
/// </summary>
/// <remarks>
/// Do not add a converter-less constructor overload for the convenience of a derived class: it would
/// compile and silently lose the comparison in <see cref="CompleteAuthenticationAsync"/>, which is what
/// keeps a request from being answered for an end user it did not name.
/// </remarks>
/// <param name="logger">Logger for tracking completion events and errors.</param>
/// <param name="fingerprints">Names a CIBA request id in a record by its fingerprint.</param>
/// <param name="storage">Storage for persisting authentication request state.</param>
/// <param name="subjectTypeConverter">Seals a session's subject the way the requesting client sees it,
/// so the end user who authenticated can be compared against the one the request named.</param>
/// <param name="statusNotifier">Wakes a client waiting on a long poll, or null for a mode whose clients
/// never wait on one.</param>
/// <param name="clock">Stamps when the end user approved the request, which a revocation at its client is measured against.</param>
public abstract partial class AuthenticationCompletionHandler(
    ILogger<AuthenticationCompletionHandler> logger,
    CredentialFingerprints fingerprints,
    IBackChannelRequestStorage storage,
    ISubjectTypeConverter subjectTypeConverter,
    TimeProvider clock,
    IBackChannelLongPollingService? statusNotifier)
{
    /// <summary>
    /// The fingerprint that stands for a CIBA request id in this handler's and its delivery mode's records.
    /// </summary>
    protected Fingerprint FingerprintOf([Credential] string? authenticationRequestId) => fingerprints.Of(authenticationRequestId);

    /// <summary>
    /// Completes the authentication process by marking the request as authenticated and delegating
    /// to the mode-specific delivery implementation.
    /// </summary>
    /// <param name="tenant">The tenant the request is completed at, which outside a request is the definition the tenant catalog returns.</param>
    /// <param name="authenticationRequestId">The auth_req_id identifying the authentication request.</param>
    /// <param name="request">The authentication request carrying the grant the end user approved. Its
    /// own Status is not read: whether this request may still be answered is decided from the STORED
    /// record, so a caller cannot make the decision by setting a field on its own copy.</param>
    /// <param name="clientInfo">Client information including delivery mode configuration.</param>
    /// <param name="expiresIn">How long the approved record is kept in the store. It does not extend the request: a poll after the request's own expiry is answered expired_token however long the record is kept.</param>
    /// <returns>A task representing the asynchronous authentication completion operation.</returns>
    /// <remarks>
    /// This method:
    /// <list type="bullet">
    ///   <item>Refuses unless the STORED record reads Pending and its ExpiresAt has not come</item>
    ///   <item>Refuses an answer from somebody other than the end user the request named, or at an
    ///   authentication level its essential acr does not accept, by denying or removing according to the
    ///   mode</item>
    ///   <item>Sets the request status to Authenticated</item>
    ///   <item>Delegates to HandleDeliveryAsync for mode-specific token delivery (poll/ping/push)</item>
    /// </list>
    /// Called by AuthenticationCompletionRouter after determining the appropriate delivery mode handler.
    /// </remarks>
    /// <exception cref="InvalidOperationException">The store does not hold, under this identifier, a
    /// PENDING record whose expiry has not come. The full statement of the condition, and why it is stated that way rather than as a
    /// list of causes, is on <see cref="IAuthenticationCompletionHandler.CompleteAsync"/>.</exception>
    public async Task CompleteAuthenticationAsync(
        TenantDefinition tenant,
        [Credential] string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn)
    {
        // One authentication, one completion, read from STORAGE, as a host may set Status on its own copy. The refusal
        // never says why: an absent record has many causes, and naming one would mislead an operator.
        var stored = await ReadPendingAsync(tenant, authenticationRequestId, "completed");

        // What the request recorded comes from the STORED record, as a host's own copy carries none of it, and goes
        // onto that copy, which the checks below and the token endpoint judge.
        request.RequestedSubjects = stored.RequestedSubjects;
        request.RequestedAuthorizationDetails = stored.RequestedAuthorizationDetails;
        // A request stored before the levels were recorded reads them from its grant, which still holds what the
        // client asked for until the host completes it.
        request.RequiredAuthContextClassRefs = stored.RequiredAuthContextClassRefs
            ?? stored.AuthorizedGrant.Context.RequestedClaims.RequiredAuthContextClassRefs()
                .Match<string[]?>(levels => levels, _ => null);
        request.ClientNotificationEndpoint = stored.ClientNotificationEndpoint;
        request.ClientNotificationToken = stored.ClientNotificationToken;
        request.ExpiresAt = stored.ExpiresAt;

        // The grant must name the requesting client. Refused with the STORED record, or the denial would make the token
        // endpoint answer the asking client invalid_grant.
        if (!string.Equals(
                request.AuthorizedGrant.Context.ClientId,
                stored.AuthorizedGrant.Context.ClientId,
                StringComparison.Ordinal))
        {
            LogGrantNamesAnotherClient(FingerprintOf(authenticationRequestId), stored.AuthorizedGrant.Context.ClientId);
            await RefuseAsync(tenant, authenticationRequestId, stored, GrantForAnotherClient, expiresIn);
            return;
        }

        // OpenID Connect Core 1.0 section 3.1.2.2: no tokens for a user other than the one named. Judged here, not in
        // the router, so each mode refuses its own way.
        if (request.RequestedSubjects is { } accepted &&
            !subjectTypeConverter.Names(tenant, request.AuthorizedGrant.AuthSession, accepted, clientInfo))
        {
            LogAuthenticatedUserNotTheOneRequested(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await RefuseAsync(tenant, authenticationRequestId, request, NotTheRequestedEndUser, expiresIn);
            return;
        }

        // OpenID Connect Core 1.0 section 5.5.1.1: an unmet essential acr fails the authentication, judged now as the
        // level exists only on the completing session.
        if (!AuthenticationLevels.Accept(
                request.RequiredAuthContextClassRefs,
                stored.AuthorizedGrant.Context.RequestedClaims,
                request.AuthorizedGrant.AuthSession.AuthContextClassRef))
        {
            LogAuthenticationLevelNotTheOneRequired(FingerprintOf(authenticationRequestId), clientInfo.ClientId);
            await RefuseAsync(tenant, authenticationRequestId, request, NotTheRequiredLevel, expiresIn);
            return;
        }

        // Narrowing authorization_details is the host's to do (RFC 9396 section 7), widening is not. An EMPTY granted
        // set completes: a host refuses through its own denial path, and may issue a token without any.
        if (EscapedAuthorizationDetailTypes(request) is { Length: > 0 } escaped)
        {
            LogGrantedAuthorizationDetailsExceedTheRequest(
                FingerprintOf(authenticationRequestId), clientInfo.ClientId, string.Join(", ", escaped));

            await RefuseAsync(tenant, authenticationRequestId, request, WidensTheRequest, expiresIn);
            return;
        }

        // Entry content is judged elsewhere: poll and ping at redemption, which answers with RFC 9396's code rather
        // than access_denied, and push in PushModeCompletionHandler.

        // Approval time, unless stated, is what a revocation is measured against. Whether a scope was named comes from
        // the stored request, not the context the host may have rebuilt.
        request.AuthorizedGrant = request.AuthorizedGrant with
        {
            AuthorizedAt = request.AuthorizedGrant.AuthorizedAt ?? clock.GetUtcNow(),
            Context = request.AuthorizedGrant.Context with
            {
                ClientNamedNoScope = stored.AuthorizedGrant.Context.ClientNamedNoScope,
            },
        };

        request.Status = BackChannelAuthenticationStatus.Authenticated;

        await HandleDeliveryAsync(tenant, authenticationRequestId, request, clientInfo, expiresIn);
    }

    /// <summary>
    /// The <c>authorization_details</c> types the grant carries and the request never asked for, empty when
    /// the grant stays inside what was requested.
    /// </summary>
    /// <remarks>
    /// Types only. RFC 9396 section 6.1 defines no universal comparator for "is this entry a narrowing
    /// of that one", so
    /// what can be judged without knowing a type's schema is whether an entry of that type was asked for at
    /// all. An entry that cannot be read as a JSON object counts as escaped: the conversion drops it silently,
    /// and "nothing escaped" would then be a statement about what could be read rather than about the grant.
    /// </remarks>
    private static string[] EscapedAuthorizationDetailTypes(BackChannelAuthenticationRequest request)
    {
        if (request.AuthorizedGrant.Context.AuthorizationDetails is not { Count: > 0 } granted)
            return [];

        // Null is a request stored by a build without this field, not one asking for nothing (an empty array); judging
        // it would refuse approved authentications mid-upgrade.
        if (request.RequestedAuthorizationDetails is not { } requested)
            return [];

        if (granted.ToTypedArray() is not { } typed || typed.Length != granted.Count)
            return ["an entry that is not a JSON object"];

        // Absence is refused on its own rather than compared as a stand-in value, which a client could
        // otherwise request as a real type and thereby admit every entry that has none.
        if (Array.Exists(typed, detail => detail.Type is null))
            return ["an entry carrying no type"];

        var requestedTypes = AuthorizationDetailTypes.NamedBy(requested);

        return typed
            .Select(detail => detail.Type!)
            .Where(type => !requestedTypes.Contains(type))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    /// <summary>
    /// Denies a pending request on the end user's behalf, because they refused it on their device.
    /// </summary>
    /// <remarks>
    /// The refusal each mode makes of an answer it cannot accept, with the reason CIBA Core 1.0 gives the end
    /// user's own: poll leaves the request denied for the client to read, ping also tells the client to come
    /// and read it, push removes it and delivers the error.
    /// </remarks>
    /// <param name="tenant">The tenant the request is completed at, which outside a request is the definition the tenant catalog returns.</param>
    /// <param name="authenticationRequestId">The auth_req_id the end user refused.</param>
    /// <param name="expiresIn">How long a denied request stays readable, for the modes that leave one.</param>
    /// <exception cref="InvalidOperationException">The store does not hold, under this identifier, a
    /// PENDING record whose expiry has not come: a request already answered, removed or expired cannot be refused either.</exception>
    public async Task DenyAuthenticationAsync(TenantDefinition tenant, [Credential] string authenticationRequestId, TimeSpan expiresIn)
    {
        var stored = await ReadPendingAsync(tenant, authenticationRequestId, "denied");
        await RefuseAsync(tenant, authenticationRequestId, stored, EndUserDenied, expiresIn);
    }

    /// <summary>
    /// The stored record, when it is still pending; otherwise the refusal every answer to a request gets.
    /// </summary>
    /// <param name="tenant">The tenant the request is completed at.</param>
    /// <param name="authenticationRequestId">The request being answered.</param>
    /// <param name="answered">What the caller was doing, for the message: completed or denied.</param>
    private async Task<BackChannelAuthenticationRequest> ReadPendingAsync(TenantDefinition tenant, [Credential] string authenticationRequestId, string answered)
    {
        // A pending record outlives its expiry so a late poll is told expired_token, so its presence no longer says it
        // may still be answered: one whose ExpiresAt has come is refused as one that is gone
        var stored = await storage.TryGetAsync(tenant, authenticationRequestId);
        if (stored is { Status: BackChannelAuthenticationStatus.Pending })
        {
            if (clock.GetUtcNow() < stored.ExpiresAt)
                return stored;

            LogExpiredBeforeAnswered(FingerprintOf(authenticationRequestId), answered);
            throw NotPending(answered, stored);
        }

        LogNotPendingOnCompletion(FingerprintOf(authenticationRequestId), answered, stored?.Status.ToString());
        throw NotPending(answered, stored);
    }

    /// <summary>
    /// Refuses, and logs, an answer that found the request already taken - by a rival answer, or because the
    /// store let the claim expire - so a caller that lost is never told it succeeded.
    /// </summary>
    /// <param name="authenticationRequestId">The request that could not be taken.</param>
    protected InvalidOperationException ClaimLost([Credential] string authenticationRequestId)
    {
        LogNotPendingOnCompletion(FingerprintOf(authenticationRequestId), Answered, null);
        return NotPending(Answered, null);
    }

    private const string Answered = "answered";

    /// <summary>
    /// The refusal of an answer to a request that is not pending, worded once for every caller.
    /// </summary>
    /// <param name="answered">What the caller was doing: completed or denied.</param>
    /// <param name="stored">The record found, or null when there was none. One still reading pending is refused
    /// because its expiry has come.</param>
    internal static InvalidOperationException NotPending(string answered, BackChannelAuthenticationRequest? stored)
        => new(
            $"The authentication request cannot be {answered}: the stored record "
            + stored switch
            {
                null => "is not there" + OnlyAPendingRequest,
                { Status: BackChannelAuthenticationStatus.Pending } =>
                    "has expired. The client has to make a new authentication request.",
                _ => $"reads {stored.Status} rather than {BackChannelAuthenticationStatus.Pending}" + OnlyAPendingRequest,
            });

    private const string OnlyAPendingRequest =
        ". Only a pending request can be answered. Recovering from a failed delivery means asking the end user " +
        "again rather than answering the same request twice.";

    // access_denied throughout (CIBA Core 1.0); the descriptions stay within the printable ASCII of section 12,
    // without a double quote or backslash.
    private static readonly OidcError EndUserDenied =
        new(ErrorCodes.AccessDenied, "The end user denied the authorization request");

    private static readonly OidcError NotTheRequestedEndUser =
        new(ErrorCodes.AccessDenied, "The authenticated end user is not the one the request named");

    private static readonly OidcError NotTheRequiredLevel =
        new(ErrorCodes.AccessDenied, "The end user authenticated at a level the request does not accept");

    private static readonly OidcError WidensTheRequest =
        new(ErrorCodes.AccessDenied, "The grant carries authorization_details the request did not ask for");

    private static readonly OidcError GrantForAnotherClient =
        new(ErrorCodes.AccessDenied, "The grant names another client than the one the request came from");

    /// <summary>
    /// Refuses a request, for <paramref name="refusal"/>: the end user said no, or the answer does not answer
    /// the request - another end user, a level it does not accept, authorization_details it did not ask for,
    /// a grant for another client.
    /// </summary>
    /// <remarks>
    /// Denying and leaving the request behind is right for a mode whose client polls, since the poll is what
    /// carries the outcome back. A mode that notifies or delivers overrides this, because its client learns
    /// of the outcome only from what it is sent.
    /// </remarks>
    /// <param name="tenant">The tenant the request is completed at.</param>
    /// <param name="authenticationRequestId">The request refused.</param>
    /// <param name="request">The request as it is written back, carrying where the client is notified.</param>
    /// <param name="refusal">Why, in the terms a push-mode client is sent.</param>
    /// <param name="expiresIn">How long a denied request stays readable.</param>
    protected virtual Task RefuseAsync(
        TenantDefinition tenant,
        [Credential] string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        OidcError refusal,
        TimeSpan expiresIn)
        => DenyRequestAsync(tenant, authenticationRequestId, request, expiresIn);

    /// <summary>
    /// Handles the token delivery according to the specific delivery mode (poll, ping, or push).
    /// Derived classes implement the specific delivery logic for their mode.
    /// </summary>
    /// <param name="tenant">The tenant the request is completed at.</param>
    /// <param name="authenticationRequestId">The authentication request identifier.</param>
    /// <param name="request">The authenticated request containing the authorized grant.</param>
    /// <param name="clientInfo">Client information including delivery mode configuration.</param>
    /// <param name="expiresIn">How long the approved record is kept in the store. It does not extend the request: a poll after the request's own expiry is answered expired_token however long the record is kept.</param>
    protected abstract Task HandleDeliveryAsync(
        TenantDefinition tenant,
        [Credential] string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        ClientInfo clientInfo,
        TimeSpan expiresIn);

    /// <summary>
    /// Validates that the required notification endpoint and bearer token are configured.
    /// Both are mandatory for ping and push modes per CIBA specification.
    /// </summary>
    /// <param name="endpoint">The client notification endpoint.</param>
    /// <param name="token">The client notification token.</param>
    /// <param name="deliveryMode">Name of the mode for logging (e.g., "Push mode", "Ping mode").</param>
    /// <param name="clientId">The client identifier.</param>
    /// <param name="authenticationRequestId">The authentication request identifier.</param>
    /// <returns>True if both endpoint and token are present; otherwise, false.</returns>
    protected bool ValidateNotificationConfiguration(
        [NotNullWhen(true)] Uri? endpoint,
        [NotNullWhen(true)] string? token,
        string deliveryMode,
        string clientId,
        [Credential] string authenticationRequestId)
    {
        var hasToken = token != null;
        if (hasToken && endpoint != null)
            return true;

        LogMissingNotificationConfig(
            deliveryMode,
            clientId,
            FingerprintOf(authenticationRequestId),
            endpoint?.ToString() ?? "null",
            hasToken);

        return false;
    }

    /// <summary>
    /// Whether the tokens of <paramref name="request"/> may be sent to the notification endpoint it was taken for: the
    /// identifier they carry is sealed for the client as it is now, so the client has to hold that endpoint still.
    /// </summary>
    protected static bool HoldsTheEndpointOf(BackChannelAuthenticationRequest request, ClientInfo clientInfo)
        => PairwiseSectors.AdmitsPushDeliveredTo(clientInfo, request.ClientNotificationEndpoint);

    /// <summary>
    /// Marks the authentication request as denied and persists the status to storage.
    /// This is used when configuration errors or token generation failures prevent successful authentication.
    /// </summary>
    /// <param name="tenant">The tenant the request is completed at.</param>
    /// <param name="authenticationRequestId">The authentication request identifier.</param>
    /// <param name="request">The authentication request to mark as denied.</param>
    /// <param name="expiresIn">How long the denied status remains in storage for client polling.</param>
    protected async Task DenyRequestAsync(
        TenantDefinition tenant,
        [Credential] string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        TimeSpan expiresIn)
    {
        request.Status = BackChannelAuthenticationStatus.Denied;
        await StoreAsync(tenant, authenticationRequestId, request, expiresIn);
    }

    /// <summary>
    /// Writes the request and wakes whoever is waiting on it.
    /// </summary>
    /// <remarks>
    /// One place, so that a handler cannot write a status without waking whoever waits on it. No derived
    /// handler holds an <see cref="IBackChannelRequestStorage"/> of its own any more, which is what makes
    /// this the only write path today - and NOT something the compiler enforces: a field initialised from
    /// a primary-constructor parameter captures nothing, so one line takes that door back. What holds it
    /// shut is <c>NoCompletionHandlerKeepsItsOwnStorage</c> in the unit tests, which reads the TYPES
    /// rather than the call sites and so covers a handler that does not exist yet. The previous shape,
    /// where each handler had its own storage field, is how ping came to signal nothing while its clients
    /// waited and how push kept writing past this method afterwards.
    /// <para>
    /// A transition made by REMOVING the request rather than writing it wakes nobody, deliberately, and
    /// only push makes one from here - through <see cref="TakeRequestAsync"/>, because a denied request
    /// its client can never read is an orphan. Two more removals live outside this class entirely: the
    /// grant handler drops a request whose stored expiry has passed and answers expired_token, and a
    /// redemption drops the request it just answered. Neither passes through here, so a signal added to
    /// this class would not fire for them. A waiter woken by any of the three would read a record that is
    /// gone, which is what its own timeout already handles.
    /// </para>
    /// <para>
    /// Whether anybody IS waiting is not this method's question either. Push never writes through it:
    /// it takes the request instead, and no push client is ever a waiter, so push hands no notifier.
    /// </para>
    /// </remarks>
    /// <param name="tenant">The tenant the request is completed at.</param>
    /// <param name="authenticationRequestId">The authentication request identifier.</param>
    /// <param name="request">The request whose status has just changed.</param>
    /// <param name="expiresIn">How long the stored record remains available.</param>
    protected async Task StoreAsync(
        TenantDefinition tenant,
        [Credential] string authenticationRequestId,
        BackChannelAuthenticationRequest request,
        TimeSpan expiresIn)
    {
        await storage.UpdateAsync(tenant, authenticationRequestId, request, expiresIn);

        if (statusNotifier != null)
        {
            await statusNotifier.NotifyStatusChangeAsync(authenticationRequestId, request.Status);
        }
    }

    /// <summary>
    /// Takes the request away, for a mode that answers by removing it rather than by writing a status.
    /// </summary>
    /// <remarks>
    /// Beside <see cref="StoreAsync"/> so that a derived handler needs no storage of its own, which is
    /// what keeps the write path from having a second door. Nobody is woken: a waiter reading a record
    /// that has just gone learns nothing its own timeout does not already tell it.
    /// </remarks>
    /// <param name="tenant">The tenant the request is completed at.</param>
    /// <param name="authenticationRequestId">The request to take away.</param>
    /// <returns>The request, when this caller took it - which means the protocol ran to the end and this
    /// caller's own claim was still in the store; otherwise null. A null covers the record not being
    /// there, somebody else having taken it, and a claim that expired mid-protocol, which happens to a
    /// single caller with nobody to lose to. A store fault after the removal raises rather than
    /// returning null.</returns>
    protected Task<BackChannelAuthenticationRequest?> TakeRequestAsync(TenantDefinition tenant, [Credential] string authenticationRequestId)
        => storage.TryRemoveAsync(tenant, authenticationRequestId);
}
