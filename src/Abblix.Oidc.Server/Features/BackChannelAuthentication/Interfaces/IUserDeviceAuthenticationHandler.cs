// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;

/// <summary>
/// Defines the contract for initiating user authentication on a device in the context of a backchannel authentication
/// flow. This interface is responsible for handling the initiation of the authentication process for the end-user
/// on their device, based on a validated backchannel authentication request.
/// </summary>
/// <remarks>
/// <para><strong>Implementation Guide:</strong></para>
/// <para>
/// Implement this interface to integrate your authentication mechanism with CIBA. Your implementation should:
/// </para>
/// <list type="bullet">
///   <item>Send authentication request to user's device (push notification, SMS, email, etc.)</item>
///   <item>Display binding_message if present in the request</item>
///   <item>Handle user approval/denial asynchronously</item>
///   <item>Update authentication status when user responds</item>
/// </list>
///
/// <para><strong>Example Implementation with Ping Mode Support:</strong></para>
/// <code>
/// public class MyUserDeviceAuthenticationHandler : IUserDeviceAuthenticationHandler
/// {
///     private readonly ITenantCatalog _tenants;
///     private readonly IBackChannelRequestStorage _storage;
///     private readonly IAuthenticationCompletionHandler _completion;
///     private readonly ISessionIdGenerator _sessionIdGenerator;
///     private readonly IMyPushNotificationService _pushService;
///     private readonly IMyUserCodes _userCodes;
///     private readonly IMyRequestIds _requestIds;
///     private readonly TimeProvider _clock;
///
///     public async Task&lt;Result&lt;AuthSession, OidcError&gt;&gt; InitiateAuthenticationAsync(
///         TenantDefinition tenant,
///         ValidBackChannelAuthenticationRequest request)
///     {
///         // Extract user hint and send authentication request to their device
///         var userIdentifier = ExtractUserIdentifier(request);
///         var bindingMessage = request.Model.BindingMessage;
///
///         // Only this handler can tell a right user_code from a wrong one. Without one, none was required.
///         if (request.Model.UserCode is { } userCode &amp;&amp;
///             !await _userCodes.IsCodeOfAsync(userIdentifier, userCode))
///         {
///             return new OidcError(ErrorCodes.AccessDenied, "The user code is not valid");
///         }
///
///         // The scope to show the end user is the one the request is served with, request.Scope, not
///         // request.Model.Scope as the client sent it: an ignored offline_access is left out of the first only.
///
///         // The levels an essential acr requires, or null when it requires none. The device interaction
///         // has to reach one of them: completion refuses an authentication at any other level.
///         var requiredLevels = request.RequiredAuthContextClassRefs;
///
///         // Send push notification to user's device. The tenant id travels with it, because the answer
///         // arrives outside any request to this server, where nothing else names the tenant.
///         // The auth_req_id does not exist yet, so the device answers with the session id (see MyRequestStorage).
///         var sessionId = _sessionIdGenerator.GenerateSessionId();
///         await _pushService.SendAuthRequestAsync(
///             tenant.Id, sessionId, userIdentifier, bindingMessage, requiredLevels);
///
///         // Name the end user being reached. The request is stored as pending, and the end user approves or
///         // denies it later on their device. An error returned here refuses the request, and nothing is stored.
///         return new AuthSession(
///             userIdentifier,
///             SessionId: sessionId,
///             AuthenticationTime: _clock.GetUtcNow(),
///             IdentityProvider: "local");
///     }
///
///     // Called when user approves on their device
///     public async Task OnUserApprovedAsync(string tenantId, string sessionId, string userId, string authenticatedLevel)
///     {
///         var tenant = await _tenants.FindByIdAsync(tenantId, CancellationToken.None);
///         if (tenant == null) return;
///
///         var authReqId = await _requestIds.FindAsync(sessionId);
///         if (authReqId == null) return;
///
///         // Retrieve the stored authentication request. A request the end user answered too late is kept
///         // past its expiry, so a late poll can be told expired_token, and completion refuses it: an answer
///         // after ExpiresAt has nothing left to complete
///         var storedRequest = await _storage.TryGetAsync(tenant, authReqId);
///         if (storedRequest == null || storedRequest.ExpiresAt &lt;= _clock.GetUtcNow()) return;
///
///         // Create authenticated session, carrying the level the device interaction actually reached
///         var authSession = new AuthSession(
///             userId,
///             SessionId: _sessionIdGenerator.GenerateSessionId(),
///             AuthenticationTime: _clock.GetUtcNow(),
///             IdentityProvider: "local")
///         {
///             AuthContextClassRef = authenticatedLevel,
///         };
///
///         // Carry the end user's answer on the grant. A `with` expression replaces it and carries every
///         // other member of the stored record unchanged.
///         //
///         // Nothing needs to touch Status - the denial below goes through DenyAsync. A host that does
///         // set it on its own copy changes nothing either way: completion reads the STORED record and
///         // writes whatever it decides itself.
///         var authenticated = storedRequest with
///         {
///             AuthorizedGrant = new AuthorizedGrant(authSession, storedRequest.AuthorizedGrant.Context),
///         };
///
///         // Completion selects the mode-specific handler from the client's registered delivery mode
///         // (PollModeCompletionHandler, PingModeCompletionHandler or PushModeCompletionHandler).
///         await _completion.CompleteAsync(
///             tenant,
///             authReqId,
///             authenticated,
///             TimeSpan.FromMinutes(5));
///     }
///
///     // Called when user denies on their device
///     public async Task OnUserDeniedAsync(string tenantId, string sessionId)
///     {
///         var tenant = await _tenants.FindByIdAsync(tenantId, CancellationToken.None);
///         if (tenant == null) return;
///
///         var authReqId = await _requestIds.FindAsync(sessionId);
///         if (authReqId == null) return;
///
///         // A denial after the request's expiry has nothing left to deny, and is refused as completion is
///         var storedRequest = await _storage.TryGetAsync(tenant, authReqId);
///         if (storedRequest == null || storedRequest.ExpiresAt &lt;= _clock.GetUtcNow()) return;
///
///         // Denial tells the client the way its delivery mode learns anything: a poll client reads
///         // access_denied (and a long poll is woken), a ping client is told to come and read it, a push
///         // client is sent the error. Writing Denied into storage directly would reach none of them.
///         await _completion.DenyAsync(tenant, authReqId, TimeSpan.FromMinutes(5));
///     }
/// }
///
/// // The auth_req_id is made when the request is stored, after InitiateAuthenticationAsync has returned. This
/// // wrapper is where the host learns it. Registered after the library:
/// // services.Decorate&lt;IBackChannelRequestStorage, MyRequestStorage&gt;();
/// public class MyRequestStorage(IBackChannelRequestStorage inner, IMyRequestIds requestIds)
///     : IBackChannelRequestStorage
/// {
///     public async Task&lt;string&gt; StoreAsync(
///         TenantDefinition tenant, BackChannelAuthenticationRequest request, TimeSpan expiresIn)
///     {
///         var authReqId = await inner.StoreAsync(tenant, request, expiresIn);
///         await requestIds.SaveAsync(request.AuthorizedGrant.AuthSession.SessionId, authReqId, expiresIn);
///         return authReqId;
///     }
///
///     // The other members call the inner storage
/// }
/// </code>
///
/// <para><strong>Token Delivery Modes:</strong></para>
/// <para>
/// The <see cref="IAuthenticationCompletionHandler.CompleteAsync"/> method automatically handles
/// mode-specific behavior based on the client's registered <c>backchannel_token_delivery_mode</c>:
/// </para>
/// <list type="bullet">
///   <item>
///     <strong>Poll Mode:</strong> Stores the authenticated request in
///     <see cref="IBackChannelRequestStorage"/>. No token exists yet - the client polls the token
///     endpoint with its <c>auth_req_id</c>, and the tokens are minted there when it redeems.
///   </item>
///   <item>
///     <strong>Ping Mode:</strong> Stores the authenticated request as poll mode does, then sends an
///     HTTP POST notification via <see cref="INotificationDeliveryService"/> to the client's
///     <c>client_notification_endpoint</c> carrying the <c>auth_req_id</c>. The tokens are minted at
///     the token endpoint when the client redeems, exactly as in poll mode.
///   </item>
///   <item>
///     <strong>Push Mode:</strong> Generates tokens via <see cref="ITokenRequestProcessor"/> and delivers
///     them directly via <see cref="INotificationDeliveryService"/> to the client's
///     <c>client_notification_endpoint</c>. This is the only mode where the tokens exist before the
///     client asks for them. The request is taken from storage before they are minted, so it is gone
///     whatever the delivery does, because a push client never comes to the token endpoint. CIBA Core 1.0
///     does not require that removal - it says nothing about what the OP keeps - so it is this library's
///     choice.
///   </item>
/// </list>
///
/// <para><strong>Partial consent (RFC 9396 authorization_details):</strong></para>
/// <para>
/// The grant carried on the stored request is what will be issued, so an end user who approved part of
/// what the client asked for is expressed by replacing its <c>AuthorizationContext</c> before completing:
/// keep the entries they agreed to, drop the ones they refused, and hand the result to
/// <see cref="IAuthenticationCompletionHandler.CompleteAsync"/>. The example above copies the context
/// unchanged, which is the "they agreed to all of it" case.
/// </para>
/// <para>
/// This is the only moment such an answer exists. <see cref="IUserDeviceAuthenticationHandler.InitiateAuthenticationAsync"/>
/// runs before the end user has seen anything - the session it returns names who is about to be reached,
/// and the request is stored pending either way - so there is nothing to narrow there.
/// </para>
/// <para>
/// Narrowing is yours to decide; widening is refused. Completion compares the grant's
/// <c>authorization_details</c> types against what the client actually sent, and a type the request never
/// carried denies the request rather than issuing it. RFC 9396 section 7 has the server return what was granted,
/// which is only meaningful while "granted" stays inside "requested".
/// </para>
///
/// <para><strong>Additional Key Points:</strong></para>
/// <list type="bullet">
///   <item><strong>Binding Message:</strong> Display request.Model.BindingMessage to user for transaction confirmation</item>
///   <item><strong>Scope:</strong> Show the user request.Scope, the scope the request is served with, not request.Model.Scope</item>
///   <item><strong>User Code:</strong> If request.Model.UserCode is present, require user to confirm it</item>
///   <item><strong>Authentication:</strong> All notifications use Bearer token from <c>client_notification_token</c></item>
/// </list>
///
/// <para><strong>Security contract - user_code verification (CIBA Core 1.0 section 7.1):</strong></para>
/// <para>
/// The library validates only the <em>presence</em> of <c>user_code</c> when the provider and client
/// require it (see <see cref="Endpoints.BackChannelAuthentication.Validation.UserCodeValidator"/>); it
/// deliberately does not - and cannot - verify the code's <em>value</em>, because the secret is known
/// only to the end-user and the user's authentication device, which this handler owns. Your
/// implementation therefore <strong>MUST</strong> verify <c>request.Model.UserCode</c> against the
/// user's actual code as part of the device interaction, and <strong>MUST NOT</strong> return a
/// successful <see cref="AuthSession"/> unless that check passed. A wrong or absent code MUST resolve
/// to a failed <see cref="Result{TValue,TError}"/> (typically <c>access_denied</c>).
/// Treating presence-validation as sufficient leaves the code unenforced and defeats its purpose.
/// </para>
/// </remarks>
public interface IUserDeviceAuthenticationHandler
{
    /// <summary>
    /// Initiates the authentication process for the user on their device, based on a validated backchannel
    /// authentication request.
    /// This may involve sending a notification to the user's device, starting an out-of-band
    /// authentication process, or performing other steps required to authenticate the user asynchronously.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="request">The validated backchannel authentication request containing user and client information
    /// required to initiate the authentication process.</param>
    /// <returns>
    /// The session naming the end user being reached, on which the request is stored as pending, or the error the
    /// request is refused with, in which case nothing is stored. A session of an end user other than the one an
    /// <c>id_token_hint</c> or a requested <c>sub</c> names is refused too.
    /// </returns>
    Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(TenantDefinition tenant, ValidBackChannelAuthenticationRequest request);
}
