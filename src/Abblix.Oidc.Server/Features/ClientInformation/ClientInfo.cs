// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientIdMetadataDocuments;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.ClientInformation;

/// <summary>
/// Contains information about a client in an OAuth2/OpenID Connect context.
/// </summary>
/// <remarks>
/// This record encapsulates the details necessary to identify and configure the behavior of a client application
/// within an OAuth2 or OpenID Connect framework. It includes identifiers, secrets, and configuration options
/// that dictate how the client interacts with the authorization server and is authenticated or authorized during
/// the token issuance process.
/// </remarks>
public record ClientInfo(string ClientId)
{
    /// <summary>
    /// Identifies the client's unique identifier as recognized by the authorization server.
    /// It is used in various OAuth 2.0 and OpenID Connect flows to represent the client application.
    /// </summary>
    public string ClientId { get; set; } = ClientId;

    /// <summary>
    /// Whether the client was resolved from the metadata document its identifier names, so the server's fetches of
    /// its URIs are held to the special-purpose address registries as written, and a host's
    /// <see cref="IRedirectUriTrustPolicy"/> can tell such a client from one somebody registered. Set by the server,
    /// never by configuration or a stored record: it is neither written to nor read from JSON.
    /// </summary>
    [JsonIgnore]
    [Experimental(ClientIdMetadataDocumentsExperiment.DiagnosticId, UrlFormat = ClientIdMetadataDocumentsExperiment.UrlFormat)]
    public bool ResolvedFromMetadataDocument { get; internal set; }

    /// <summary>
    /// Whether somebody answering for the deployment let the client in, decided when the client was created and kept
    /// with it: <see cref="ClientTrust.Trusted"/>, the default, for a client the host declares, and the value the
    /// server set for one it registered or resolved. A record naming none is trusted.
    /// </summary>
    /// <remarks>
    /// A host changing it writes the client's record, and every replica answers from that record once it reads it
    /// again: a registration in the host's <see cref="MultiTenancy.ITenantClientRegistrationStore"/> on its next lookup,
    /// a client declared in a tenant read from a tenant store at the next reading of the store
    /// (<see cref="OidcOptions.RefreshTenantsEvery"/>). A client resolved from its metadata document has it decided
    /// again as the document is fetched again, within <see cref="ClientIdMetadataDocumentOptions.MaximumCacheDuration"/>.
    /// </remarks>
    public ClientTrust Trust { get; set; }

    /// <summary>
    /// Classifies the client based on its ability to securely maintain a client secret. Derived from
    /// <see cref="TokenEndpointAuthMethod"/>: <c>none</c> yields <see cref="ClientType.Public"/>; any
    /// other authentication method (secrets, keys, certificates) yields <see cref="ClientType.Confidential"/>.
    /// </summary>
    /// <remarks>
    /// The catch-all arm is the rule, not a fallback: the set of authentication methods is open, since a host
    /// registers its own <see cref="ClientAuthentication.IClientAuthenticator"/> implementations, and a method
    /// this library has never heard of still carries a credential. Enumerating the known methods here would
    /// classify every host-added one as public.
    /// </remarks>
    public ClientType ClientType => ClientTypeOf(TokenEndpointAuthMethod);

    /// <summary>
    /// The type of a client authenticating at the token endpoint with <paramref name="tokenEndpointAuthMethod"/>, as
    /// <see cref="ClientType"/> derives it.
    /// </summary>
    /// <param name="tokenEndpointAuthMethod">The client's token endpoint authentication method.</param>
    internal static ClientType ClientTypeOf(string tokenEndpointAuthMethod) => tokenEndpointAuthMethod switch
    {
        ClientAuthenticationMethods.None => ClientType.Public,
        _ => ClientType.Confidential,
    };

    /// <summary>
    /// Whether an update to <paramref name="tokenEndpointAuthMethod"/> makes this client, which authenticates now,
    /// public.
    /// </summary>
    /// <param name="tokenEndpointAuthMethod">The token endpoint authentication method the update states.</param>
    internal bool BecomesPublicWith(string tokenEndpointAuthMethod)
        => (ClientType, ClientTypeOf(tokenEndpointAuthMethod)) switch
        {
            (ClientType.Confidential, ClientType.Public) => true,
            (ClientType.Public, ClientType.Public) or (_, ClientType.Confidential) => false,
            var clientTypes => throw new InvalidOperationException(
                $"Unexpected {nameof(ClientType)}: {clientTypes}"),
        };

    /// <summary>
    /// A collection of secrets associated with the client, used for authenticating the client to the authorization server.
    /// Multiple secrets can be provided for added security.
    /// </summary>
    public ClientSecret[]? ClientSecrets { get; set; }

    /// <summary>
    /// Specifies the URIs where the user-agent can be redirected after authorization.
    /// These URIs must be pre-registered and match the redirect URI provided in the authorization request.
    /// </summary>
    public Uri[] RedirectUris { get; set; } = [];

    /// <summary>
    /// Specifies the URIs where the user-agent can be redirected after logging out from the client application.
    /// This allows for a seamless user experience upon logout.
    /// </summary>
    public Uri[] PostLogoutRedirectUris { get; set; } = [];

    /// <summary>
    /// Indicates whether the client is to use Proof Key for Code Exchange (PKCE) in the authorization code flow,
    /// enhancing security for public clients. A native app and a public client use PKCE whatever this states, as
    /// <see cref="EffectivePkceRequired"/> answers.
    /// </summary>
    /// <remarks>
    /// False marks the client as an OAuth 2.0 client in the sense of OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 1.8,
    /// where "Which rules apply to a given client is determined by the authorization server's configuration for that
    /// client". Section 7.5.1.1 has the server enforce code_challenge and code_verifier "unless both of the following
    /// criteria are met: The client is a confidential client" and "there is reasonable assurance by the authorization
    /// server that the client implements the OpenID Connect nonce mechanism properly". Such a client may then send an
    /// authorization request without a code_challenge, including one carrying no nonce, which OpenID Connect Core 1.0
    /// section 3.1.2.1 leaves optional in the code flow, so the server cannot have that assurance of every request it
    /// admits: setting this to false is the deployment's statement that the client is held to OAuth 2.0 rather than to
    /// OAuth 2.1.
    /// </remarks>
    public bool? PkceRequired { get; set; } = true;

    /// <summary>
    /// Whether the client uses PKCE when nothing else requires it: always for a native app and for a public client,
    /// otherwise what it states, or true when it states nothing.
    /// </summary>
    /// <remarks>
    /// The authorization endpoint asks this of every client, however it entered the server, so a client registered or
    /// stored with <see cref="PkceRequired"/> false is held to it as a client the host declares is.
    /// </remarks>
    public bool EffectivePkceRequired => RequiresPkce(PkceRequired, TokenEndpointAuthMethod, ApplicationType);

    /// <summary>
    /// Whether a client stating <paramref name="pkceRequired"/> uses PKCE, as <see cref="EffectivePkceRequired"/>
    /// answers it, so registration refuses the statement this would override.
    /// </summary>
    /// <remarks>
    /// RFC 8252 section 8.1: "Authorization servers SHOULD reject authorization requests from native apps that don't
    /// use PKCE". RFC 9700 section 2.1.1 has "Public clients MUST use PKCE", a requirement of the client, which this
    /// server chooses to enforce: a public client has no credential, so its code is bound to it by PKCE alone.
    /// </remarks>
    /// <param name="pkceRequired">What the client states about PKCE.</param>
    /// <param name="tokenEndpointAuthMethod">The client's token endpoint authentication method.</param>
    /// <param name="applicationType">The client's application type.</param>
    internal static bool RequiresPkce(bool? pkceRequired, string tokenEndpointAuthMethod, string applicationType)
        => applicationType == ApplicationTypes.Native
           || ClientTypeOf(tokenEndpointAuthMethod) == ClientType.Public
           || (pkceRequired ?? true);

    /// <summary>
    /// Indicates if the client is allowed to use the "plain" method for PKCE.
    /// It is recommended to use stronger methods like "S256" for enhanced security.
    /// An update that makes the client public (RFC 7592) sets it back to the default.
    /// </summary>
    public bool PlainPkceAllowed { get; set; } = false;

    /// <summary>
    /// The validity period of an authorization code issued to this client.
    /// Shorter durations are recommended for higher security.
    /// </summary>
    public TimeSpan AuthorizationCodeExpiresIn { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Specifies the lifetime of access tokens issued to this client.
    /// Shorter access token lifetimes reduce the risk of token leakage.
    /// </summary>
    public TimeSpan AccessTokenExpiresIn { get; set; } = DefaultAccessTokenExpiresIn;

    /// <summary>
    /// The access token lifetime a client takes unless one is set on it, a dynamically registered client included.
    /// </summary>
    internal static readonly TimeSpan DefaultAccessTokenExpiresIn = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Whether every access token issued to this client names one resource. An authorization may still grant several
    /// resources, and each token request names the one its access token is for (RFC 8707 section 2.2): a token request
    /// naming several, or naming none while its grant holds several, is refused with <c>invalid_target</c>. A request
    /// that has no later token request to name one at, an authorization request returning an access token, a device
    /// authorization request or a backchannel authentication request, is refused for naming several itself.
    /// </summary>
    public bool SingleResourceAccessTokens { get; set; }

    /// <summary>
    /// Configures the behavior and properties of refresh tokens issued to this client,
    /// such as their expiration and renewal policies.
    /// </summary>
    public RefreshTokenOptions RefreshToken { get; set; } = new();

    /// <summary>
    /// Determines the validity period of identity tokens issued to this client.
    /// Shorter durations enhance security by reducing the window of misuse.
    /// </summary>
    public TimeSpan IdentityTokenExpiresIn { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Options for configuring front-channel logout behavior, allowing the client to participate in logout requests
    /// initiated by other clients.
    /// </summary>
    public FrontChannelLogoutOptions? FrontChannelLogout { get; set; }

    /// <summary>
    /// Options for configuring back-channel logout behavior, enabling the server to directly notify
    /// the client of logout events.
    /// </summary>
    public BackChannelLogoutOptions? BackChannelLogout { get; set; }

    /// <summary>
    /// Defines the response types that the client is permitted to use, or null when the client does not
    /// state them and the default in <see cref="EffectiveResponseTypes"/> applies.
    /// This controls how tokens are issued in response to an authorization request. An empty list closes
    /// the authorization endpoint to the client and leaves every other endpoint and grant as they are: it
    /// is the shape of a resource server that only introspects tokens, or of a client of the client
    /// credentials, CIBA or device grant.
    /// </summary>
    /// <remarks>
    /// Null and empty mean different things. Null is "not stated", and the default applies. An empty
    /// list is stated, and the default does not apply: the client may use none of the values this
    /// property lists.
    ///
    /// Null rather than a defaulted value on purpose, so that a registry kept in configuration says what
    /// the client may do and nothing else. The .NET configuration binder adds to a collection a property
    /// already holds instead of replacing it, so a default stored here would arrive on every bound client
    /// on top of what the file lists, silently and in the direction of more permission.
    /// Read <see cref="EffectiveResponseTypes"/> to decide anything.
    /// </remarks>
    public string[][]? AllowedResponseTypes { get; set; }

    /// <summary>
    /// The response types this client may actually use: what it states, or the authorization code
    /// response when it states nothing. A client that states an empty list gets an empty list, which
    /// permits no authorization request at all.
    /// </summary>
    public string[][] EffectiveResponseTypes => AllowedResponseTypes ?? [[ResponseTypes.Code]];

    /// <summary>
    /// Specifies the grant types the client is authorized to use when obtaining tokens from the token
    /// endpoint, or null when the client does not state them and the default in
    /// <see cref="EffectiveGrantTypes"/> applies.
    /// </summary>
    /// <inheritdoc cref="AllowedResponseTypes" path="/remarks"/>
    public string[]? AllowedGrantTypes { get; set; }

    /// <summary>
    /// The grant types this client may actually use: what it states, or the authorization code grant
    /// when it states nothing. A client that states an empty list gets an empty list, which permits no
    /// grant at all.
    /// </summary>
    public string[] EffectiveGrantTypes => AllowedGrantTypes ?? [GrantTypes.AuthorizationCode];

    /// <summary>
    /// Whether this client may use the grant type: the one answer both the token endpoint refusing a grant with
    /// <c>unauthorized_client</c> and the issuance of a credential only that grant redeems ask, so the server never
    /// hands out what it then refuses.
    /// </summary>
    /// <param name="grantType">The grant type, as the <c>grant_type</c> parameter names it.</param>
    internal bool MayUseGrantType(string grantType) => EffectiveGrantTypes.Contains(grantType, StringComparer.Ordinal);

    /// <summary>
    /// Optionally restricts the <c>response_mode</c> values this client may use, pinning the channel through
    /// which the authorization response is delivered. When set to a non-empty list, a request is rejected unless
    /// its effective response mode (the explicit <c>response_mode</c>, or the flow default when the parameter is
    /// omitted) is a member of the list, compared by exact, case-sensitive string match. This lets a host close a
    /// response-mode downgrade: a client the host intends to run with
    /// <see cref="Abblix.Oidc.ResponseModes.FormPost"/> cannot be driven with <c>fragment</c> or
    /// <c>query</c> on a crafted request, nor by omitting the parameter to inherit the flow default. The
    /// restriction is applied on top of, and after, the flow-compatibility check. When <c>null</c> or empty (the
    /// default) it imposes no per-client restriction. A dynamically registered client sets it with the
    /// <c>response_modes</c> metadata of FAPI 2.0 Message Signing section 5.3.3.
    /// </summary>
    public string[]? AllowedResponseModes { get; set; }

    /// <summary>
    /// Whether the client may receive offline access, and whether its authorization request has to ask for consent
    /// with <c>prompt=consent</c> to receive it. Disabled by default.
    /// </summary>
    public OfflineAccess OfflineAccess { get; set; }

    /// <summary>
    /// Lets this client receive the offline access it is allowed from an authorization request whose response carries
    /// an access token through the user agent, as with the <c>code token</c> and <c>code id_token token</c> response
    /// types. Off by default.
    /// </summary>
    /// <remarks>
    /// OpenID Connect Core 1.0 section 17.4: "this specification mandates ignoring the offline access request when the
    /// Access Token is transmitted through the User Agent", since an access token exposed there could be used to
    /// reach the UserInfo endpoint and should not be one that enables offline access. A client built on servers that
    /// issued the refresh token anyway keeps working while it moves to a response type returning the access token from
    /// the token endpoint alone. Granted by the host, never through dynamic client registration, and no wider than
    /// <see cref="OfflineAccess"/> allows. An update of a dynamically registered client (RFC 7592) builds the client
    /// anew, so it takes <see cref="Common.Configuration.NewClientOptions.AllowOfflineAccessWithUserAgentAccessToken"/>
    /// again, replacing whatever the host set on that one client.
    /// </remarks>
    public bool AllowOfflineAccessWithUserAgentAccessToken { get; set; } = false;

    /// <summary>
    /// The set of JSON Web Keys used by the client, typically for signing request objects and decrypting
    /// identity tokens or encrypted user information.
    /// </summary>
    public JsonWebKeySet? Jwks { get; set; }

    /// <summary>
    /// The publicly accessible URL where the client's JSON Web Key Set (JWKS) can be retrieved.
    /// </summary>
    public Uri? JwksUri { get; set; }

    /// <summary>
    /// Specifies the algorithm that must be used for signing identity token responses issued to this client.
    /// Per Back-Channel Logout 1.0 section 2.4 logout tokens are signed in the same manner as ID Tokens, so this
    /// value also serves as the default signing algorithm for back-channel logout tokens unless
    /// <see cref="LogoutTokenSignedResponseAlgorithm"/> overrides it.
    /// </summary>
    public string IdentityTokenSignedResponseAlgorithm { get; set; } = SigningAlgorithms.RS256;

    /// <summary>
    /// The algorithm used to sign back-channel logout tokens issued to this client. When null
    /// (the default), the value of <see cref="IdentityTokenSignedResponseAlgorithm"/> applies -
    /// Back-Channel Logout 1.0 section 2.4 signs logout tokens in the same manner as ID Tokens, and this
    /// property makes that otherwise implicit coupling visible and overridable per client. There is
    /// no registered DCR metadata parameter for it, so the override is host-side configuration only.
    /// </summary>
    public string? LogoutTokenSignedResponseAlgorithm { get; set; }

    /// <summary>
    /// Controls whether claims about the authenticated user are included directly in the identity token
    /// instead of being obtained separately via the UserInfo endpoint.
    /// </summary>
    public bool ForceUserClaimsInIdentityToken { get; set; } = false;

    /// <summary>
    /// RFC 9396 section 10: the client's per-client allowlist of authorization-detail <c>type</c>
    /// values it may use in <c>authorization_details</c> requests. DCR-exposed
    /// (<c>authorization_details_types</c>). Semantics:
    /// <list type="bullet">
    /// <item><description><c>null</c> - no per-client constraint; the client may use any
    /// <c>type</c> the server understands.</description></item>
    /// <item><description>Empty array - the client cannot use RAR; every
    /// <c>authorization_details</c> entry is rejected at request time regardless of
    /// <c>type</c>.</description></item>
    /// <item><description>Non-empty array - only the listed <c>type</c> values are accepted
    /// for this client; entries with other types are rejected with
    /// <c>invalid_authorization_details</c>.</description></item>
    /// </list>
    /// </summary>
    public string[]? AuthorizationDetailsTypes { get; set; }

    /// <summary>
    /// When <c>true</c>, the <c>authorization_details</c> claim is emitted on the ID token
    /// for this client in addition to the access token and introspection response. Default
    /// <c>false</c>. RFC 9396 is silent on id_token; default-off preserves role separation
    /// between identity assertion (id_token) and authorization payload (access token +
    /// introspection). Host-controlled behavioural extension - NOT exposed via DCR (no
    /// OIDC wire metadata for this), mirroring the
    /// <see cref="ForceUserClaimsInIdentityToken"/> precedent.
    /// </summary>
    public bool ForceAuthorizationDetailsInIdentityToken { get; set; } = false;

    /// <summary>
    /// RFC 8693 section 2.1 per-client allowlist of <c>subject_token_type</c> URIs this client may submit
    /// to the Token Exchange grant. Independent of <see cref="EffectiveGrantTypes"/> -- a client must
    /// have <c>urn:ietf:params:oauth:grant-type:token-exchange</c> in
    /// <see cref="EffectiveGrantTypes"/> to invoke the grant, and the requested
    /// <c>subject_token_type</c> must additionally satisfy this allowlist.
    /// <list type="bullet">
    /// <item><description><c>null</c>: no constraint (any of <see cref="TokenExchangeTokenTypes"/> the
    /// AS can validate is accepted).</description></item>
    /// <item><description>Empty array: forbidden -- every Token Exchange request from this client is
    /// rejected with <c>invalid_request</c> regardless of <c>subject_token_type</c>.</description></item>
    /// <item><description>Non-empty array: allowlist -- only the listed type URIs are accepted; any other
    /// is rejected.</description></item>
    /// </list>
    /// Mirrors the <see cref="AuthorizationDetailsTypes"/> tri-state pattern.
    /// </summary>
    public Uri[]? TokenExchangeAllowedSubjectTokenTypes { get; set; }

    /// <summary>
    /// Whether <see cref="TokenExchangeAllowedSubjectTokenTypes"/> admits the token type: the one answer the Token
    /// Exchange grant refusing a token type and the issuance of a token only an exchange may redeem both ask.
    /// </summary>
    /// <remarks>
    /// A token type is an identifier compared as written (RFC 8693 section 3), so the URIs are compared by their
    /// spelling rather than as equivalent addresses.
    /// </remarks>
    /// <param name="tokenType">The token type URI, as the request names it.</param>
    internal bool MayExchangeTokenType(Uri tokenType)
        => TokenExchangeAllowedSubjectTokenTypes is not { } allowlist ||
           allowlist.Any(allowed => string.Equals(allowed.OriginalString, tokenType.OriginalString, StringComparison.Ordinal));

    /// <summary>
    /// Whether this client may receive a refresh token: whether it may redeem one, through the refresh token grant or
    /// through a token exchange naming it as the subject token (RFC 8693 section 3) where its token types admit it.
    /// </summary>
    /// <remarks>
    /// The one answer both the issuance of a refresh token and the authorization steps ignoring an
    /// <c>offline_access</c> ask, so the server neither issues a refresh token the token endpoint then refuses nor has
    /// the end user consent to offline access the client cannot receive.
    /// </remarks>
    internal bool MayReceiveRefreshToken()
        => MayUseGrantType(GrantTypes.RefreshToken) ||
           MayUseGrantType(GrantTypes.TokenExchange) && MayExchangeTokenType(RefreshTokenType);

    private static readonly Uri RefreshTokenType = new(TokenExchangeTokenTypes.RefreshToken);

    /// <summary>
    /// The scope without an <c>offline_access</c> this client may not receive a refresh token for
    /// (<see cref="MayReceiveRefreshToken"/>), which a device authorization or a backchannel authentication request
    /// has ignored as if never asked for.
    /// </summary>
    /// <param name="scope">The scope a request names or is served with.</param>
    internal string[] ReceivableScope(string[] scope)
        => !scope.Contains(Scopes.OfflineAccess, StringComparer.Ordinal) || MayReceiveRefreshToken()
            ? scope
            : [.. scope.Where(value => value != Scopes.OfflineAccess)];

    /// <summary>
    /// The scope a device authorization or a backchannel authentication request is served with: the one it names
    /// without an ignored <c>offline_access</c> (<see cref="ReceivableScope"/>), or else <see cref="DefaultScope"/>
    /// likewise, or null when <see cref="RequireScope"/> refuses a request naming none. A request naming only an
    /// ignored <c>offline_access</c> names none.
    /// </summary>
    /// <param name="requested">The scope the request names, empty when it names none.</param>
    internal string[]? ReceivableScopeServedFor(string[] requested)
        => ScopeServedFor(ReceivableScope(requested)) is { } served ? ReceivableScope(served) : null;

    /// <summary>
    /// RFC 8693 section 2.1 per-client allowlist of <c>audience</c> values this client may request when
    /// exchanging a token. The requested audience is written into the issued token's <c>aud</c>
    /// claim, so without a constraint a client could mint a token for any target service it names.
    /// This allowlist is therefore <b>default-deny</b>, unlike the unconstrained-by-default
    /// <see cref="TokenExchangeAllowedSubjectTokenTypes"/>:
    /// <list type="bullet">
    /// <item><description><c>null</c> or empty array: the client may not request any <c>audience</c>
    /// -- a Token Exchange request carrying one is rejected with <c>invalid_target</c>.</description></item>
    /// <item><description>Non-empty array: allowlist -- only the listed audience values are accepted;
    /// any other is rejected with <c>invalid_target</c>.</description></item>
    /// </list>
    /// A request that omits <c>audience</c> is unaffected.
    /// </summary>
    public string[]? TokenExchangeAllowedAudiences { get; set; }

    /// <summary>
    /// The locations this client answers for when it acts as a resource server, matched against the
    /// RFC 9396 section 2.2 <c>locations</c> of an <c>authorization_details</c> entry and, under
    /// <see cref="CrossClientSubjectTokenExchange.AddressedToClient"/>, against the audience of a subject token
    /// issued to another client. Introspecting a token issued to somebody else returns the entries addressed to
    /// one of these, and nothing when the list is absent.
    /// </summary>
    /// <remarks>
    /// RFC 9396 section 9 obliges the server to make the granted details available to the resource server
    /// enforcing them, and allows either channel: the access token, or the introspection response.
    /// A deployment whose access tokens are readable by their audience needs neither this member nor
    /// the disclosure, since the details ride in the token. One encrypting them to its own keys has
    /// only introspection left, and this is how a resource server names itself for it.
    /// <para>
    /// Absent by default, so no existing deployment starts disclosing anything.
    /// </para>
    /// <para>
    /// Matching is TEXTUAL and exact. RFC 9396 section 12 requires it: "No additional transformation or
    /// normalization is to be done in evaluating equivalence of string values". A location is
    /// therefore compared to what is written here character for character, so a trailing slash, a
    /// spelled-out default port or a different case is a different location. Write the value exactly
    /// as the clients spell it in <c>locations</c>.
    /// </para>
    /// <para>
    /// The type is <see cref="Uri"/> so a value that is not one is refused where it was written, not
    /// silently never matched. That catches most of what a typo produces and not all of it: a missing
    /// scheme with a port (<c>payments.example.com:8443</c>) parses, with the whole name read as the
    /// scheme and an empty host, and then matches nothing.
    /// </para>
    /// </remarks>
    public Uri[]? ResourceLocations { get; set; }

    /// <summary>
    /// Which subject tokens issued to another client this client may present at the token exchange grant.
    /// <see cref="ClientInformation.CrossClientSubjectTokenExchange.Refused"/> by default, the guard against a
    /// confused deputy turning a token issued to somebody else into one of its own;
    /// <see cref="ClientInformation.CrossClientSubjectTokenExchange.AddressedToClient"/> for a resource server
    /// delegating upstream with the tokens presented to it;
    /// <see cref="ClientInformation.CrossClientSubjectTokenExchange.Any"/> for a broker trusted with tokens issued
    /// to others. An update that makes the client public (RFC 7592) sets it back to the default.
    /// </summary>
    public CrossClientSubjectTokenExchange CrossClientSubjectTokenExchange { get; set; }

    /// <summary>
    /// Marks this client as a protected resource entitled to introspect tokens issued to other clients.
    /// RFC 7662 section 4: the authorization server "SHOULD require protected resources to be specifically authorized
    /// to call the introspection endpoint". This is that authorization.
    /// </summary>
    /// <remarks>
    /// Without it a caller may only ask about tokens issued to itself, which is the one caller RFC 7662 is not
    /// written for: section 2.1 has the protected resource make the call, and a protected resource is by construction
    /// not the client the token was issued to. Such a caller would otherwise be told a live token does not
    /// exist, the answer section 2.2 reserves for a token that was never issued or that the caller may not ask about.
    /// <para>
    /// The response is narrowed for a token issued to somebody else: the end-user identifier and any claims
    /// beyond the members RFC 7662 section 2.2 defines are withheld, per section 5 - "omitting privacy-sensitive information
    /// from an introspection response is the simplest way of minimizing privacy issues".
    /// </para>
    /// This is granted by the host, never through dynamic client registration. A client may take a restriction
    /// upon itself, but a permission handed out on request is not a permission.
    /// </remarks>
    public bool AllowCrossClientIntrospection { get; set; } = false;

    /// <summary>
    /// What this client's authentication assertions may name as their audience, and in which form: the issuer identifier
    /// RFC 10070 section 4 requires, as a string, and for a client the host lets keep an older form while it changes,
    /// the token endpoint URL (<see cref="ClientAssertionAudiences.TokenEndpoint"/>), the backchannel authentication
    /// endpoint URL CIBA Core 1.0 section 7.1 names
    /// (<see cref="ClientAssertionAudiences.BackChannelAuthenticationEndpoint"/>), the pushed authorization request
    /// endpoint URL RFC 9126 section 2 named before RFC 10070 section 5 replaced it
    /// (<see cref="ClientAssertionAudiences.PushedAuthorizationRequestEndpoint"/>), an array holding any of them beside
    /// other values (<see cref="ClientAssertionAudiences.AllowArray"/>), or several of these.
    /// </summary>
    /// <remarks>
    /// RFC 10070 makes the authorization server "reject any JWT that does not contain its issuer identifier as its sole
    /// audience value", which a client written to Core's "The Audience SHOULD be the URL of the Authorization Server's
    /// Token Endpoint", or to RFC 7523's array, does not meet. A value beyond
    /// <see cref="ClientAssertionAudiences.Issuer"/> departs from that MUST for the one client granted it, while every
    /// other client stays held to the rule. Section 6 of that RFC permits no such departure: it only warns that such
    /// clients "may not interoperate with authorization servers that strictly enforce the updated requirements", which
    /// is why a host may choose it.
    /// <para>
    /// A value left unset, zero, reads as <see cref="ClientAssertionAudiences.Issuer"/>, so a host that stores its
    /// clients itself and has no value for this one holds the client to the rule. A configured set without
    /// <see cref="ClientAssertionAudiences.Issuer"/>, or naming a value the enumeration does not define, is refused at
    /// startup, and one beyond the issuer alone is refused for a client held to FAPI 2.0, at startup and when the
    /// client authenticates.
    /// </para>
    /// <para>
    /// This is granted by the host, never through dynamic client registration. An update of a dynamically registered
    /// client (RFC 7592) builds the client anew, so it takes
    /// <see cref="Common.Configuration.NewClientOptions.ClientAssertionAudiences"/> again, replacing whatever the host
    /// set on that one client.
    /// </para>
    /// </remarks>
    public ClientAssertionAudiences ClientAssertionAudiences
    {
        get => field.ByDefault(ClientAssertionAudiences.Issuer);
        set => field = value.ByDefault(ClientAssertionAudiences.Issuer);
    } = ClientAssertionAudiences.Issuer;

    /// <summary>
    /// Describes how the client authenticates to the token endpoint per RFC 6749 section 2.3 / OIDC Core section 9.
    /// Common values include <c>client_secret_basic</c>, <c>client_secret_post</c>, <c>private_key_jwt</c>,
    /// <c>client_secret_jwt</c>, <c>tls_client_auth</c> (RFC 8705), and <c>none</c> (public clients).
    /// Drives the value of <see cref="ClientType"/>.
    /// </summary>
    public string TokenEndpointAuthMethod { get; set; } = ClientAuthenticationMethods.ClientSecretBasic;

    /// <summary>
    /// TLS client authentication metadata (RFC 8705) for tls_client_auth method.
    /// </summary>
    public TlsClientAuthOptions? TlsClientAuth { get; set; }

    /// <summary>
    /// RFC 9449 section 5.2 client metadata (<c>dpop_bound_access_tokens</c>): when <c>true</c>,
    /// the client MUST present a valid DPoP proof on the token endpoint and the issued
    /// access token will be DPoP-bound (<c>cnf.jkt</c>). When <c>false</c>, DPoP is
    /// opportunistic - a valid proof still binds the token, otherwise a Bearer token is
    /// issued.
    /// </summary>
    public bool RequireDPoP { get; set; } = false;

    /// <summary>
    /// RFC 9126 section 6 client metadata (<c>require_pushed_authorization_requests</c>): when <c>true</c>,
    /// a pushed authorization request is the only way this client may start an authorization flow -
    /// a request arriving at the authorization endpoint without a PAR-issued request URI is rejected
    /// even when the server-wide requirement is off. FAPI-grade clients set this so a granular
    /// server-side toggle cannot silently weaken them.
    /// </summary>
    public bool RequirePushedAuthorizationRequests { get; set; } = false;

    /// <summary>
    /// RFC 9101 section 10.5 client metadata (<c>require_signed_request_object</c>): when <c>true</c>,
    /// this client must deliver its authorization request parameters as a signed request object
    /// (via the request parameter or a pushed authorization request) - plain-parameter requests and
    /// unsigned request objects are rejected.
    /// </summary>
    public bool RequireSignedRequestObject { get; set; } = false;

    /// <summary>
    /// RFC 8705 section 3.4 client metadata (<c>tls_client_certificate_bound_access_tokens</c>): when
    /// <c>true</c>, access tokens issued to this client are certificate-bound whenever the token
    /// request arrives over mutual TLS, independently of the client authentication method. A public client's
    /// refresh token is then bound to the same certificate, which every refresh presents (section 4). A client
    /// authenticating with mutual TLS without it gets no certificate binding, unless its security profile
    /// issues certificate-bound tokens only.
    /// </summary>
    public bool TlsClientCertificateBoundAccessTokens { get; set; } = false;

    /// <summary>
    /// A named security profile this client asks to be held to, ON TOP of whatever the deployment
    /// demands of every client. <see cref="ClientSecurityProfile.Fapi2"/> forces the FAPI 2.0
    /// control bundle (PKCE restricted to <c>S256</c>, Pushed Authorization Requests,
    /// sender-constrained tokens, code-only responses), <see cref="ClientSecurityProfile.Fapi1Advanced"/> the
    /// FAPI 1.0 Advanced one (signed request objects and only their parameters, sender-constrained tokens), and
    /// either prevents the individual toggles above from weakening it.
    ///
    /// It can only tighten. <see cref="ClientSecurityProfile.None"/> names no controls of its
    /// own and therefore changes nothing where the deployment names some: a server-wide profile is
    /// a floor every client stands on, so no registration can take a client out from under it. That
    /// matters because such a registration would not read as a decision to weaken the server, and
    /// one of them is enough to leave a deployment serving a client under none of the controls it
    /// turned on.
    ///
    /// <c>null</c> (the default) states no preference and leaves the client on
    /// <see cref="MultiTenancy.TenantDefinition.DefaultSecurityProfile"/> alone.
    ///
    /// Set by the host, never through dynamic client registration. An update of a dynamically registered client
    /// (RFC 7592) keeps it and is judged under it.
    /// </summary>
    public ClientSecurityProfile? SecurityProfile { get; set; }

    /// <summary>
    /// Determines the algorithm used for signing responses from the UserInfo endpoint.
    /// This can enhance the security of transmitted user information.
    /// </summary>
    public string UserInfoSignedResponseAlgorithm { get; set; } = SigningAlgorithms.None;

    /// <summary>
    /// A URL pointing to the client's policy documentation, providing transparency on how user data
    /// is handled and protected.
    /// </summary>
    public Uri? PolicyUri { get; set; }

    /// <summary>
    /// A URL pointing to the client's terms of service, outlining the legal agreement between the user
    /// and the service provider.
    /// </summary>
    public Uri? TermsOfServiceUri { get; set; }

    /// <summary>
    /// A URL pointing to an image file representing the client's logo, which can be displayed in user interfaces
    /// during authorization.
    /// </summary>
    public Uri? LogoUri { get; set; }

    /// <summary>
    /// A URI that allows third-party sites to initiate a login by the client, facilitating integrations and
    /// single sign-on scenarios.
    /// </summary>
    public Uri? InitiateLoginUri { get; set; }

    /// <summary>
    /// Specifies the subject identifier type requested by the client. This influences how the authorization server
    /// represents the authenticated user's identity to the client, affecting privacy and uniqueness across different
    /// clients. Common types include "public" and "pairwise".
    /// </summary>
    public string? SubjectType { get; set; } = SubjectTypes.Public;

    /// <summary>
    /// Used in conjunction with pairwise subject identifiers to calculate the subject value returned to the client.
    /// This field is particularly relevant to ensuring user privacy by providing a different subject identifier
    /// to each client, even if it's the same end-user. It typically contains a URL or a unique identifier
    /// representing the client's sector.
    /// </summary>
    public string? SectorIdentifier { get; set; }

    /// <summary>
    /// The sector identifier URI the client registered (OpenID Connect Core 1.0 section 8.1), kept so the
    /// registration responses return it; <see cref="SectorIdentifier"/> is the host derived from it.
    /// </summary>
    public Uri? SectorIdentifierUri { get; set; }

    /// <summary>
    /// Indicates whether the login hint token should be parsed and validated as a JSON Web Token (JWT).
    /// </summary>
    /// <remarks>
    /// If this property is set to <c>false</c>, it means the login hint token is not in JWT format.
    /// In this case, the client is responsible for parsing and validating the token as part of the validation flow,
    /// as the authorization server will not handle its validation automatically.
    /// </remarks>
    public bool ParseLoginHintTokenAsJwt { get; set; } = true;

    /// <summary>
    /// The backchannel token delivery mode to be used by this client. This determines how tokens are delivered
    /// during backchannel authentication.
    /// </summary>
    public string? BackChannelTokenDeliveryMode { get; set; }

    /// <summary>
    /// The endpoint where backchannel client notifications are sent for this client.
    /// </summary>
    public Uri? BackChannelClientNotificationEndpoint { get; set; }

    /// <summary>
    /// The signing algorithm used for backchannel authentication requests sent to this client.
    /// </summary>
    public string? BackChannelAuthenticationRequestSigningAlg { get; set; }

    /// <summary>
    /// Indicates whether the backchannel authentication process supports user codes for this client.
    /// </summary>
    public bool BackChannelUserCodeParameter { get; set; } = false;

    /// <summary>
    /// The list of allowed URI values to validate the <c>request_uri</c> parameter in authorization requests.
    /// </summary>
    /// <remarks>
    /// The <c>request_uri</c> parameter references a pre-hosted authorization request object.
    /// This property specifies the valid URIs that can be included in the <c>request_uri</c> parameter.
    /// By defining this list, the server ensures that only pre-approved and secure URIs are accepted,
    /// mitigating risks such as unauthorized or malicious requests.
    /// </remarks>
    public Uri[] RequestUris { get; set; } = [];

    /// <summary>
    /// Describes the type of application represented by the client, such as "web" or "native".
    /// </summary>
    public string ApplicationType { get; set; } = ApplicationTypes.Web;

    /// <summary>
    /// An array of contact email addresses associated with the client, primarily used for support purposes.
    /// </summary>
    public string[]? Contacts { get; set; }

    /// <summary>
    /// A human-readable name for the client application,
    /// which can be displayed to users during the authorization process.
    /// </summary>
    public string? ClientName { get; set; }

    /// <summary>
    /// A URL pointing to a web page providing information about the client application.
    /// This is typically used to offer additional context to users during the authorization process.
    /// </summary>
    public Uri? ClientUri { get; set; }

    /// <summary>
    /// The maximum time in seconds since the user's authentication that the client accepts.
    /// Requests exceeding this time will require re-authentication of the user.
    /// </summary>
    public TimeSpan? DefaultMaxAge { get; set; }

    /// <summary>
    /// Indicates whether the authorization server must include the `auth_time` claim in the ID token.
    /// </summary>
    public bool? RequireAuthTime { get; set; }

    /// <summary>
    /// Specifies the default Authentication Context Class Reference (ACR) values for the client.
    /// These values indicate the types of authentication methods or levels of assurance required.
    /// </summary>
    public string[]? DefaultAcrValues { get; set; }

    /// <summary>
    /// Specifies the algorithm used to encrypt identity tokens issued to the client.
    /// </summary>
    public string? IdentityTokenEncryptedResponseAlgorithm { get; set; }

    /// <summary>
    /// Specifies the encryption method used to encrypt identity tokens issued to the client.
    /// </summary>
    public string? IdentityTokenEncryptedResponseEncryption { get; set; }

    /// <summary>
    /// Specifies the algorithm used to encrypt UserInfo responses returned to the client.
    /// </summary>
    public string? UserInfoEncryptedResponseAlgorithm { get; set; }

    /// <summary>
    /// Specifies the encryption method used to encrypt UserInfo responses returned to the client.
    /// </summary>
    public string? UserInfoEncryptedResponseEncryption { get; set; }

    /// <summary>
    /// RFC 9701 (<c>introspection_signed_response_alg</c>): the JWS algorithm used to sign introspection responses
    /// returned to this client as a JWT. <see cref="SigningAlgorithms.None"/> (the default) means the client receives
    /// a plain JSON introspection response; any other value opts the client into a signed JWT response.
    /// </summary>
    public string IntrospectionSignedResponseAlgorithm { get; set; } = SigningAlgorithms.None;

    /// <summary>
    /// RFC 9701 (<c>introspection_encrypted_response_alg</c>): the key-management algorithm used to encrypt
    /// introspection-response JWTs returned to the client.
    /// </summary>
    public string? IntrospectionEncryptedResponseAlgorithm { get; set; }

    /// <summary>
    /// RFC 9701 (<c>introspection_encrypted_response_enc</c>): the content-encryption algorithm used to encrypt
    /// introspection-response JWTs returned to the client.
    /// </summary>
    public string? IntrospectionEncryptedResponseEncryption { get; set; }

    /// <summary>
    /// JARM (<c>authorization_signed_response_alg</c>): the JWS algorithm used to sign authorization responses
    /// packed into a JWT for this client. Defaults to <see cref="SigningAlgorithms.RS256"/> per JARM section 3; the
    /// algorithm <c>none</c> is not permitted. Only consulted when the client requests a JWT response mode.
    /// </summary>
    public string AuthorizationSignedResponseAlgorithm { get; set; } = SigningAlgorithms.RS256;

    /// <summary>
    /// JARM (<c>authorization_encrypted_response_alg</c>): the JWE key-management algorithm used to encrypt
    /// authorization responses for this client. When set, the signed response JWT is additionally encrypted
    /// (a Nested JWT). <c>null</c> means no encryption is performed.
    /// </summary>
    public string? AuthorizationEncryptedResponseAlgorithm { get; set; }

    /// <summary>
    /// JARM (<c>authorization_encrypted_response_enc</c>): the JWE content-encryption algorithm used to encrypt
    /// authorization responses for this client. Only meaningful when
    /// <see cref="AuthorizationEncryptedResponseAlgorithm"/> is set.
    /// </summary>
    public string? AuthorizationEncryptedResponseEncryption { get; set; }

    /// <summary>
    /// Specifies the algorithm required for signing request objects sent to the authorization server.
    /// </summary>
    public string? RequestObjectSigningAlgorithm { get; set; }

    /// <summary>
    /// Specifies the algorithm required for encrypting request objects sent to the authorization server.
    /// </summary>
    public string? RequestObjectEncryptionAlgorithm { get; set; }

    /// <summary>
    /// Specifies the encryption method required for encrypting request objects sent to the authorization server.
    /// </summary>
    public string? RequestObjectEncryptionMethod { get; set; }

    /// <summary>
    /// Specifies the algorithm used to sign client authentication requests at the token endpoint.
    /// </summary>
    public string? TokenEndpointAuthSigningAlgorithm { get; set; }

    /// <summary>
    /// The scope values the client is allowed to request per RFC 7591 Section 2.
    /// </summary>
    public string[]? AllowedScopes { get; set; }

    /// <summary>
    /// The resources this client may get an access token for (RFC 8707), checked against the audience each access
    /// token carries: a resource the request names, one inferred from its scopes, one carried over from an earlier
    /// grant and the tenant's default resource indicator alike. Unset, the client may get a token for any registered
    /// resource, as a client with no <see cref="AllowedScopes"/> may ask for any scope.
    /// </summary>
    /// <remarks>
    /// Not to be confused with <see cref="ResourceLocations"/>, which describes this client acting as a resource
    /// server. The audiences a client names in token exchange are held to
    /// <see cref="TokenExchangeAllowedAudiences"/> instead.
    /// </remarks>
    public Uri[]? AllowedResources { get; set; }

    /// <summary>
    /// Whether this client may get an access token addressed to <paramref name="resource"/>.
    /// </summary>
    public bool MayGetTokenFor(Uri resource)
        => AllowedResources is not { } allowed || allowed.Contains(resource);

    /// <summary>
    /// The scope a request of this client naming none is served with: the pre-defined default RFC 6749 section 3.3
    /// lets the server use when the client omits the scope parameter.
    /// </summary>
    /// <remarks>
    /// It applies wherever a client may omit the scope and nothing else gives the request one: the authorization,
    /// device authorization and backchannel authentication requests, and the token requests of the client
    /// credentials, password and JWT bearer grants. A request naming a scope is served with the one it names. Unset
    /// or empty, such a request is served with no scope, unless <see cref="RequireScope"/> refuses it. The default is
    /// held to <see cref="AllowedScopes"/> as a scope the request named would be.
    /// </remarks>
    public string[]? DefaultScope { get; set; }

    /// <summary>
    /// Whether a request of this client naming no scope is refused with <c>invalid_scope</c>, the other answer
    /// RFC 6749 section 3.3 allows, rather than served with <see cref="DefaultScope"/>.
    /// </summary>
    public bool RequireScope { get; set; }

    /// <summary>
    /// The scope a request naming <paramref name="requested"/> is served with: that scope when it names one, or else
    /// <see cref="DefaultScope"/>, or null when <see cref="RequireScope"/> refuses a request naming none.
    /// </summary>
    /// <param name="requested">The scope the request names, empty when it names none.</param>
    public string[]? ScopeServedFor(string[] requested)
    {
        if (requested.Length > 0)
            return requested;

        if (RequireScope)
            return null;

        return DefaultScope ?? [];
    }

    /// <summary>
    /// A unique identifier for the client software per RFC 7591 Section 2.
    /// </summary>
    public string? SoftwareId { get; set; }

    /// <summary>
    /// A version identifier for the client software per RFC 7591 Section 2.
    /// </summary>
    public string? SoftwareVersion { get; set; }

    /// <summary>
    /// The software statement the client was registered with, as it was presented and validated (RFC 7591 section
    /// 2.3), or <c>null</c> for a client registered without one. The metadata it carries stays the client's through
    /// every RFC 7592 update, and every registration, read and update response returns it unmodified (RFC 7591 section
    /// 3.2.1).
    /// </summary>
    public string? SoftwareStatement { get; set; }

    /// <summary>
    /// Expiration time for this dynamically registered client in distributed cache.
    /// If not set, the default expiration configured in the server settings is used.
    /// Implements pseudo-sliding expiration: TTL is reset on each access.
    /// </summary>
    public TimeSpan? ExpiresAfter { get; set; }
}
