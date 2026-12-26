// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server;

/// <summary>
/// Named EventId constants for every <c>[LoggerMessage]</c> in this assembly,
/// grouped into nested static classes per feature area. Refer to events as
/// <c>LogEvents.Endpoints.SomeEvent</c>, <c>LogEvents.ClientAuth.SomeEvent</c>,
/// etc., from the attribute.
/// </summary>
/// <remarks>
/// This file is the range allocation; there is no companion document. Each range and sub-range carries
/// its own bounds, and where the bounds are not round, the reason.
///
/// Read the neighbours before taking a number. Several windows are narrower than they look, because
/// something that is not theirs sits inside them, and an id already in a deployment's alerts cannot move -
/// so a class needing one more takes a second window rather than displacing anybody.
///
/// The library's packages log into one process, so their numbers come from one space, and each package
/// keeps its own window: Abblix.Jwt 1000-1199; this assembly 2000-11199, less the two windows below;
/// Abblix.Oidc.Server.AspNetCore 10500-10599; Abblix.Oidc.Server.SharedSignals 10800-10899;
/// Abblix.Jwt.Vault 12000-12299; Abblix.Jwt.Azure 13000-13199; Abblix.SecurityEvents 14000-14199;
/// Abblix.SharedSignals 15000-15099; Abblix.AuthZen.Server 16000-16099. A new package takes the next free thousand. A package's window moves only in a
/// major version and only when it overlaps another package's, and the release notes give the old and the new
/// numbers, since every alert keyed on the old ones stops firing.
/// </remarks>
internal static class LogEvents
{
    /// <summary>
    /// Range 2000-2099: <c>Endpoints/Authorization</c>, <c>Endpoints/Token</c>,
    /// response builders. Each source class lives in its own nested static class
    /// with a packed sub-range inside the feature window.
    /// </summary>
    public static class Endpoints
    {
        /// <summary>
        /// <c>Endpoints/Token/Grants/JwtBearerGrantHandler.cs</c> and the parts it is built from, such as
        /// <c>JwtBearerIssuerValidator.cs</c> - RFC 7523 JWT Bearer grant validation pipeline (sub-range 2000-2019).
        /// </summary>
        public static class JwtBearer
        {
            private const int Base = 2000;

            public const int MissingAssertion = Base + 1;
            public const int AssertionTooLarge = Base + 2;
            public const int ValidationFailed = Base + 3;
            public const int MissingSubject = Base + 4;
            public const int AlgorithmNotAllowed = Base + 5;
            public const int TokenTypeNotAllowed = Base + 6;
            public const int MissingIssuedAt = Base + 7;
            public const int TooOld = Base + 8;
            public const int MissingJti = Base + 9;
            public const int ReplayDetected = Base + 10;
            public const int ScopesNotAllowed = Base + 11;
            public const int GrantSucceeded = Base + 12;
            public const int IssuerNotTrusted = Base + 13;
            public const int AudienceFailedStrict = Base + 14;
            // Base + 15 was the permissive audience refusal, no longer logged; not reused, so an old alert stays silent
            public const int MissingExpiration = Base + 16;
            public const int TokenOfAnotherKind = Base + 17;
            public const int IssuerIsServedTenant = Base + 18;
            public const int ExpirationTooFar = Base + 19;
        }

        /// <summary>
        /// <c>Endpoints/Authorization/RequestFetching/RequestUriFetcher.cs</c> - fetching
        /// of authorization request objects from a <c>request_uri</c> parameter
        /// (sub-range 2020-2039).
        /// </summary>
        public static class RequestUriFetcher
        {
            private const int Base = 2020;

            public const int ClientNotFound = Base + 1;
        }

        /// <summary>
        /// <c>Endpoints/Authorization/Validation/ClientValidator.cs</c> - validates the
        /// client referenced by an authorization request (sub-range 2040-2049).
        /// </summary>
        public static class AuthorizationClientValidator
        {
            private const int Base = 2040;

            public const int ClientNotFound = Base + 1;
            public const int ClientCannotSatisfyProfile = Base + 2;
        }

        /// <summary>
        /// <c>Endpoints/Authorization/Validation/FlowTypeValidator.cs</c> - validates the
        /// OAuth 2.0 flow derived from <c>response_type</c> (sub-range 2050-2054).
        /// </summary>
        public static class FlowTypeValidator
        {
            private const int Base = 2050;

            public const int ResponseTypePartUnsupported = Base + 1;
            public const int ResponseTypeNotAllowed = Base + 2;
            public const int ResponseTypeInvalid = Base + 3;
        }

        /// <summary>
        /// <c>Endpoints/Authorization/Validation/RedirectUriValidator.cs</c> - validates
        /// the <c>redirect_uri</c> parameter against client-registered URIs
        /// (sub-range 2055-2064).
        /// </summary>
        public static class RedirectUriValidator
        {
            private const int Base = 2055;

            public const int InvalidRedirectUri = Base + 1;
        }

        /// <summary>
        /// <c>Endpoints/Authorization/Validation/ResponseModeValidator.cs</c> - verifies
        /// that the <c>response_mode</c> is compatible with the detected flow type
        /// (sub-range 2065-2069).
        /// </summary>
        public static class ResponseModeValidator
        {
            private const int Base = 2065;

            public const int IncompatibleResponseMode = Base + 1;
            public const int ResponseModeNotAllowedForClient = Base + 2;
        }

        /// <summary>
        /// <c>Endpoints/EndSession/EndSessionRequestProcessor.cs</c> - processes RP-Initiated
        /// Logout requests per OpenID Connect RP-Initiated Logout 1.0 (sub-range 2070-2074).
        /// </summary>
        /// <remarks>
        /// <see cref="ClientNotificationFailed"/> is raised by
        /// <c>Features/LogoutNotification/SessionLogoutNotifier.cs</c>, which notifies the clients on the end
        /// session's behalf, and keeps this id because an operator may already alert on it.
        /// </remarks>
        public static class EndSessionRequestProcessor
        {
            private const int Base = 2070;

            public const int UserLoggedOut = Base + 1;
            public const int ClientNotificationFailed = Base + 2;
        }

        /// <summary>
        /// <c>Endpoints/EndSession/Validation/ClientValidator.cs</c> - resolves the client
        /// referenced by an end-session request (sub-range 2075-2079).
        /// </summary>
        public static class EndSessionClientValidator
        {
            private const int Base = 2075;

            public const int ClientNotFound = Base + 1;
        }

        /// <summary>
        /// <c>Endpoints/EndSession/Validation/PostLogoutRedirectUrisValidator.cs</c> -
        /// validates <c>post_logout_redirect_uri</c> against the client's registered URIs
        /// (sub-range 2080-2084).
        /// </summary>
        public static class PostLogoutRedirectUrisValidator
        {
            private const int Base = 2080;

            public const int InvalidPostLogoutRedirectUri = Base + 1;
            public const int RedirectWithoutClientIgnored = Base + 2;
        }

        /// <summary>
        /// <c>Endpoints/Introspection/IntrospectionRequestValidator.cs</c> - validates
        /// RFC 7662 token introspection requests (sub-range 2085-2089).
        /// </summary>
        public static class IntrospectionRequestValidator
        {
            private const int Base = 2085;

            public const int InvalidJwt = Base + 1;
            public const int PublicClientRejected = Base + 2;
            public const int CallerRateLimited = Base + 3;
        }

        /// <summary>
        /// <c>Endpoints/Revocation/RevocationRequestValidator.cs</c> - validates RFC 7009
        /// token revocation requests (sub-range 2090-2099).
        /// </summary>
        public static class RevocationRequestValidator
        {
            private const int Base = 2090;

            public const int TokenIssuedToAnotherClient = Base + 1;
            public const int TokenValidationFailed = Base + 2;
            public const int CallerRateLimited = Base + 3;
            public const int CallerAndSourceRateLimited = Base + 4;
            public const int TokenAlreadyRevoked = Base + 5;
            public const int TokenOfNoClient = Base + 6;
        }
    }

    /// <summary>
    /// Range 3000-3099: <c>Features/ClientAuthentication</c>.
    /// </summary>
    public static class ClientAuth
    {
        /// <summary>
        /// <c>Features/ClientAuthentication/JwtAssertionAuthenticatorBase.cs</c> - shared
        /// JWT assertion validation pipeline for private_key_jwt and client_secret_jwt
        /// (sub-range 3000-3019).
        /// </summary>
        public static class JwtAssertionAuthenticatorBase
        {
            private const int Base = 3000;

            public const int WrongAssertionType = Base + 1;
            public const int MissingAssertion = Base + 2;
            public const int JwtValidationError = Base + 3;
            public const int AuthMethodNotAllowed = Base + 4;
            public const int SubjectExtractionFailed = Base + 5;
            public const int IssuerSubjectMismatch = Base + 6;
            public const int MissingJti = Base + 7;
            public const int SigningAlgorithmNotAllowed = Base + 8;
            public const int MissingExpiration = Base + 9;
            public const int ReplayDetected = Base + 10;
            public const int OtherKindPresentedAsAssertion = Base + 11;
            public const int AudienceIsNotOneTheClientMayName = Base + 12;
            public const int TimestampsOutsideTheClientsProfile = Base + 13;
            public const int TimestampUnreadable = Base + 14;
            public const int TokenEndpointAudienceAccepted = Base + 15;
            public const int BackChannelAuthenticationEndpointAudienceAccepted = Base + 16;
            public const int PushedAuthorizationRequestEndpointAudienceAccepted = Base + 17;
            public const int ClientIdentifiersMismatch = Base + 18;
            public const int LifetimeTooLong = Base + 19;
        }

        /// <summary>
        /// <c>Features/ClientAuthentication/ClientSecretAuthenticator.cs</c> - base
        /// authenticator for client_secret_basic and client_secret_post
        /// (sub-range 3020-3039).
        /// </summary>
        public static class ClientSecretAuthenticator
        {
            private const int Base = 3020;

            public const int ClientNotFound = Base + 1;
            public const int WrongAuthMethod = Base + 2;
            public const int NoSecretsConfigured = Base + 3;
            public const int NoMatchingSecret = Base + 4;
            public const int SecretExpired = Base + 5;
            public const int Authenticated = Base + 6;
            public const int ClientIdentifiersMismatch = Base + 7;
        }

        /// <summary>
        /// <c>Features/ClientAuthentication/NoneClientAuthenticator.cs</c> - public
        /// clients that do not use client authentication (sub-range 3060-3069).
        /// </summary>
        public static class NoneClientAuthenticator
        {
            private const int Base = 3060;

            public const int ClientNotFound = Base + 1;
        }

        /// <summary>
        /// <c>Features/ClientAuthentication/TlsClientAuthenticator.cs</c> - RFC 8705
        /// self_signed_tls_client_auth (sub-range 3070-3084).
        /// </summary>
        public static class TlsClientAuthenticator
        {
            private const int Base = 3070;

            public const int ClientNotFound = Base + 1;
            public const int NoMatchingPublicKey = Base + 2;
            public const int Authenticated = Base + 3;
            public const int OutsideValidityPeriod = Base + 4;
            public const int UnsupportedKeyType = Base + 5;
        }

        /// <summary>
        /// <c>Features/ClientAuthentication/TlsMetadataClientAuthenticator.cs</c> -
        /// RFC 8705 tls_client_auth via Subject DN / SAN matching
        /// (sub-range 3085-3089).
        /// </summary>
        public static class TlsMetadataClientAuthenticator
        {
            private const int Base = 3085;

            public const int NoTlsMetadataConfigured = Base + 1;
            public const int Authenticated = Base + 2;
            public const int ChainNotValidated = Base + 3;
        }

        /// <summary>
        /// <c>Features/ClientAuthentication/SecurityProfileClientAuthenticator.cs</c> - the security
        /// profile a stored registration is held to: what it fails, and what it names
        /// (sub-range 3090-3099).
        /// </summary>
        public static class SecurityProfileClientAuthenticator
        {
            private const int Base = 3090;

            public const int RegistrationCannotSatisfyProfile = Base + 1;
            public const int ProfileIsNotOneThisServerDefines = Base + 2;

            /// <summary>
            /// The same refusal for a client that names no profile of its own. A number of its own
            /// rather than a second wording under <see cref="RegistrationCannotSatisfyProfile"/>, so
            /// that the absent case is selected by an id that is PRESENT rather than by the absence
            /// of a field - and so that this record goes on naming one shape per number.
            /// </summary>
            public const int RegistrationCannotSatisfyDeploymentProfile = Base + 3;
        }
    }

    /// <summary>
    /// Range 4000-4099: <c>Endpoints/DynamicClientManagement</c>.
    /// </summary>
    public static class DynamicClientManagement
    {
        /// <summary>
        /// <c>Endpoints/DynamicClientManagement/Validation/ClientIdValidator.cs</c> -
        /// cross-checks supplied <c>client_id</c> against register/update operation type
        /// per RFC 7591 section 3 / RFC 7592 section 2.2 (sub-range 4000-4019).
        /// </summary>
        public static class ClientIdValidator
        {
            private const int Base = 4000;

            public const int ClientNotFound = Base + 1;
            public const int ClientAlreadyRegistered = Base + 2;
        }

        /// <summary>
        /// <c>Endpoints/DynamicClientManagement/Validation/SoftwareStatementValidator.cs</c> -
        /// validates the <c>software_statement</c> JWT parameter per RFC 7591 section 2.3
        /// (sub-range 4020-4039).
        /// </summary>
        public static class SoftwareStatementValidator
        {
            private const int Base = 4020;

            public const int ValidationFailed = Base + 1;
            public const int IssuerNotTrusted = Base + 2;
            public const int IssuerIsServedTenant = Base + 3;
        }

        /// <summary>
        /// <c>Endpoints/DynamicClientManagement/Validation/SubjectTypeValidator.cs</c> -
        /// validates OIDC Core section 8 <c>subject_type</c> metadata and pairwise sector
        /// identifier resolution (sub-range 4040-4059).
        /// </summary>
        public static class SubjectTypeValidator
        {
            private const int Base = 4040;

            public const int SectorIdentifierMissingUris = Base + 1;
        }

        /// <summary>
        /// <c>Endpoints/DynamicClientManagement/RegisterClientRequestProcessor.cs</c> - a registration the client
        /// store did not keep (sub-range 4060-4079).
        /// </summary>
        public static class RegisterClientRequestProcessor
        {
            private const int Base = 4060;

            public const int RegistrationNotKept = Base + 1;
        }
    }

    /// <summary>
    /// Range 5000-5099: <c>Features/Tokens</c> - validation, issuance, revocation.
    /// Each source class lives in its own nested static class with a packed sub-range
    /// inside the feature window.
    /// </summary>
    public static class Tokens
    {
        /// <summary>
        /// <c>Features/Tokens/Validation/ClientJwtValidator.cs</c> - validation of JWTs
        /// issued by clients (private_key_jwt assertions, request objects)
        /// (sub-range 5000-5019).
        /// </summary>
        public static class ClientJwtValidator
        {
            private const int Base = 5000;

            public const int ValidationFailed = Base + 1;
            public const int ClientIdMismatch = Base + 2;
            public const int ClientNotDetermined = Base + 3;
            public const int ValidationSucceeded = Base + 4;
            public const int AudienceValidationFailed = Base + 5;
            public const int TimestampsOutsideTheClientsProfile = Base + 6;
            public const int TimestampUnreadable = Base + 7;
            public const int AlgorithmOutsideTheClientsProfile = Base + 8;
        }

        /// <summary>
        /// <c>Features/Tokens/LogoutTokenService.cs</c> - back-channel logout token
        /// generation per OpenID Connect Back-Channel Logout 1.0
        /// (sub-range 5020-5039).
        /// </summary>
        public static class LogoutTokenService
        {
            private const int Base = 5020;

            public const int TokenPrepared = Base + 1;
        }

        /// <summary>
        /// <c>Features/ReplayPrevention/ConfiguredReplayCache.cs</c> - JWT replay
        /// protection per RFC 7523 Section 3 and RFC 9449 section 11.1 (sub-range 5040-5059).
        /// </summary>
        public static class ConfiguredReplayCache
        {
            private const int Base = 5040;

            public const int ReplayDetected = Base + 1;
            public const int MarkedAsUsed = Base + 2;
            public const int Released = Base + 3;
        }

        /// <summary>
        /// <c>Features/JwtBearer/JwtBearerIssuerProvider.cs</c> - trusted issuer
        /// resolution and JWKS fetching for JWT Bearer assertions
        /// (sub-range 5060-5079).
        /// </summary>
        public static class JwtBearerIssuerProvider
        {
            private const int Base = 5060;

            public const int IssuerNotTrusted = Base + 1;
            public const int InvalidIssuerUri = Base + 2;
            public const int SigningKeysForUntrustedIssuer = Base + 3;
        }

        /// <summary>
        /// <c>Features/Nonces/RollingHmacNonceService.cs</c> - generic
        /// stateless-nonce issuance and validation. DPoP-Nonce per RFC 9449
        /// section 8 / section 9 is the current consumer (sub-range 5080-5099).
        /// </summary>
        public static class RollingHmacNonceService
        {
            private const int Base = 5080;

            public const int SecretGenerated = Base + 1;
            public const int ValidationFailed = Base + 2;
        }

    }

    /// <summary>
    /// Range 6000-6099: <c>Features/SecureHttpFetch</c>.
    /// </summary>
    public static class HttpFetch
    {
        /// <summary>
        /// <c>Features/SecureHttpFetch/SecureHttpFetcher.cs</c> - secure outbound
        /// HTTP fetch with SSRF protection and response validation
        /// (sub-range 6000-6019).
        /// </summary>
        public static class SecureHttpFetcher
        {
            private const int Base = 6000;

            public const int ResponseTooLarge = Base + 1;
            public const int UnexpectedContentType = Base + 2;
            public const int Timeout = Base + 3;
            public const int SsrfProtectionBlocked = Base + 4;
            public const int FetchFailed = Base + 5;
        }

        /// <summary>
        /// <c>Features/SecureHttpFetch/SecureHttpFetcherExtensions.cs</c> - JWKS
        /// fetch helpers built on top of <c>ISecureHttpFetcher</c>
        /// (sub-range 6020-6039).
        /// </summary>
        public static class SecureHttpFetcherExtensions
        {
            private const int Base = 6020;

            public const int FetchingJwks = Base + 1;
            public const int JwksEmpty = Base + 2;
            public const int JwksFetchFailed = Base + 3;
        }

        /// <summary>
        /// <c>Features/SecureHttpFetch/SsrfGuardWatch.cs</c> - reports a client whose SSRF validation
        /// was replaced by the host's own primary handler (sub-range 6040-6059).
        /// </summary>
        public static class SsrfGuardWatch
        {
            private const int Base = 6040;

            public const int ValidationReplaced = Base + 1;
        }

        /// <summary>
        /// <c>Features/SecureHttpFetch/SecureUriValidator.cs</c> - the URI checks every
        /// SSRF-guarded fetch runs before connecting.
        /// </summary>
        public static class SecureUriValidator
        {
            private const int Base = 6050;

            public const int SchemeRestrictionLifted = Base + 1;
        }
    }

    /// <summary>
    /// Range 7000-7199: <c>Features/DeviceAuthorization</c>,
    /// <c>Features/BackChannelAuthentication</c>, <c>Features/LogoutNotification</c>.
    /// </summary>
    /// <remarks>
    /// Widened from 7000-7099 rather than continued elsewhere. 7000-7099 was allocated to the last id,
    /// and the two sub-ranges that could have grown are hemmed in by a back-channel logout sender sitting
    /// between them - moving that would change ids a deployment may already alert on. 7100-7199 was free,
    /// so a class needing a third id takes a second window here and keeps its name.
    /// </remarks>
    public static class Device
    {
        /// <summary>
        /// <c>Features/DeviceAuthorization/UserCodeRateLimiter.cs</c> - RFC 8628
        /// brute-force protection for user code verification (sub-range 7000-7009).
        /// </summary>
        public static class UserCodeRateLimiter
        {
            private const int Base = 7000;

            public const int UserCodeRateLimited = Base + 1;
            public const int AddressCapReached = Base + 2;
            public const int UserCodeBlocked = Base + 3;
            public const int BruteForceDetected = Base + 4;
            public const int UserCodeVerified = Base + 5;
            public const int UserCodeAttemptsSpent = Base + 6;
            public const int FailedAttemptBudgetSpent = Base + 7;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/AuthenticationNotifiers/AuthenticationCompletionHandler.cs</c> -
        /// shared CIBA completion-handler validation (sub-range 7010-7019).
        /// </summary>
        public static class AuthenticationCompletionHandler
        {
            private const int Base = 7010;

            public const int MissingNotificationConfig = Base + 1;
            public const int AuthenticatedUserNotTheOneRequested = Base + 2;
            public const int GrantedAuthorizationDetailsExceedTheRequest = Base + 3;
            public const int NotPendingOnCompletion = Base + 4;
            public const int AuthenticationLevelNotTheOneRequired = Base + 5;
            public const int GrantNamesAnotherClient = Base + 6;
            public const int ExpiredBeforeAnswered = Base + 7;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/AuthenticationNotifiers/AuthenticationCompletionRouter.cs</c> -
        /// CIBA delivery-mode routing (sub-range 7020-7029).
        /// </summary>
        public static class AuthenticationCompletionRouter
        {
            private const int Base = 7020;

            public const int ClientNotFound = Base + 1;
            public const int NothingStored = Base + 2;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/AuthenticationNotifiers/PingModeCompletionHandler.cs</c> -
        /// CIBA ping mode token delivery (sub-range 7030-7039).
        /// </summary>
        public static class PingModeCompletionHandler
        {
            private const int Base = 7030;

            public const int SendingPingNotification = Base + 1;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/AuthenticationNotifiers/PollModeCompletionHandler.cs</c> -
        /// CIBA poll mode token delivery (sub-range 7040-7049).
        /// </summary>
        public static class PollModeCompletionHandler
        {
            private const int Base = 7040;

            public const int TokensStored = Base + 1;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/AuthenticationNotifiers/PushModeCompletionHandler.cs</c> -
        /// CIBA push mode token delivery (sub-ranges 7050-7059 and 7120-7129, the second because the first is full).
        /// </summary>
        public static class PushModeCompletionHandler
        {
            private const int Base = 7050;

            public const int DeliveryRefusedByProfile = Base;
            public const int GeneratingTokens = Base + 1;
            public const int TokensDelivered = Base + 2;
            public const int TokenGenerationFailed = Base + 3;
            public const int PushDeliveryFailed = Base + 4;
            public const int GrantedAuthorizationDetailsRefused = Base + 5;
            public const int GrantedAuthorizationDetailsFaulted = Base + 6;
            public const int TokenIssuanceFaulted = Base + 7;
            public const int GrantRevoked = Base + 8;
            public const int RevocationCheckFaulted = Base + 9;

            private const int Continued = 7120;

            public const int EndpointNotTheOneRequested = Continued;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/HttpNotificationDeliveryService.cs</c> -
        /// HTTP delivery of CIBA ping and push notifications (sub-range 7060-7069).
        /// </summary>
        public static class HttpNotificationDeliveryService
        {
            private const int Base = 7060;

            public const int SendingNotification = Base + 1;
            public const int NotificationSucceeded = Base + 2;
            public const int NotificationFailed = Base + 3;
            public const int NotificationError = Base + 4;
        }

        /// <summary>
        /// <c>Features/BackChannelAuthentication/InMemoryLongPollingService.cs</c> -
        /// in-memory long-polling status notification (sub-range 7070-7079).
        /// </summary>
        public static class InMemoryLongPollingService
        {
            private const int Base = 7070;

            public const int WaitingForStatusChange = Base + 1;
            public const int StatusChangeReceived = Base + 2;
            public const int WaitTimedOut = Base + 3;
            public const int WaitCancelled = Base + 4;
            public const int NoWaiters = Base + 5;
            public const int NotifyingWaiters = Base + 6;
        }

        /// <summary>
        /// <c>Features/LogoutNotification/BackChannelLogoutTokenSender.cs</c> -
        /// OpenID Connect Back-Channel Logout token transmission (sub-range 7085-7099).
        /// </summary>
        public static class BackChannelLogoutTokenSender
        {
            private const int Base = 7085;

            public const int RequestSent = Base + 1;
            public const int SendFailed = Base + 2;
        }

        /// <summary>
        /// <c>Features/DeviceAuthorization/UserCodeVerificationService.cs</c> - RFC 8628 user-code
        /// approval, and what the approval left behind (sub-range 7080-7082).
        /// </summary>
        public static class UserCodeVerificationService
        {
            private const int Base = 7080;

            public const int GrantedAuthorizationDetailsNotCarried = Base + 1;
            public const int GrantedAuthorizationDetailsExceedTheRequest = Base + 2;
        }

        /// <summary>
        /// <c>Endpoints/Token/Grants/DeviceCodeGrantHandler.cs</c> - what the token endpoint refuses when
        /// the stored record is not one a token can be issued from (sub-ranges 7083-7084 and 7100-7109).
        /// </summary>
        /// <remarks>
        /// Two windows rather than one, because 7083-7084 is all the original range had left: 7085-7099
        /// belongs to the back-channel logout sender above, which sits in this range and is not the device
        /// flow at all. Moving either that or the two ids below would change ids a deployment may already
        /// alert on, so the third event takes the range's continuation instead.
        /// </remarks>
        public static class DeviceCodeGrantHandler
        {
            private const int Base = 7083;

            public const int GrantedAuthorizationDetailsExceedTheRequest = Base;
            public const int GrantedAuthorizationDetailsRefused = Base + 1;

            private const int Continued = 7100;

            public const int AuthorizedRecordCarriesNoGrant = Continued;
        }

        /// <summary>
        /// <c>Features/DeviceAuthorization/DeviceAuthorizationStorage.cs</c> - the store's own reports
        /// about what it could not tidy (sub-range 7110-7119).
        /// </summary>
        /// <remarks>
        /// Placed in the range's continuation rather than beside the other device-authorization windows,
        /// because those are packed and moving any of them would change ids a deployment may already
        /// alert on. Taking 7110-7119 narrows the neighbour above from 7100-7119 to 7100-7109, and that
        /// narrowing is written there in the same change: this file is the whole allocation record, and
        /// the uniqueness test only catches ids that collide outright, never two windows that overlap.
        /// </remarks>
        public static class DeviceAuthorizationStorage
        {
            private const int Base = 7110;

            public const int UserCodeIndexNotRemovedAfterClaim = Base;
            public const int UserCodeIndexNotRemovedBeforeDiscard = Base + 1;
        }
    }

    /// <summary>
    /// Range 8000-8099: <c>Features/Licensing</c>.
    /// </summary>
    public static class Licensing
    {
        /// <summary>
        /// <c>Features/Licensing/LicenseChecker.cs</c> - runtime enforcement of
        /// client and issuer caps from the active license (sub-range 8000-8019).
        /// </summary>
        public static class LicenseChecker
        {
            private const int Base = 8000;

            public const int ClientLimitExceededByMargin = Base + 1;
            public const int ClientLimitExceeded = Base + 2;
            public const int IssuerNotAllowed = Base + 3;
            public const int IssuerLimitExceeded = Base + 4;
        }

        /// <summary>
        /// <c>Features/Licensing/LicenseManager.cs</c> - license lifecycle events
        /// (expiring soon, grace period, expired, a renewal granting less) (sub-range 8020-8039).
        /// </summary>
        public static class LicenseManager
        {
            private const int Base = 8020;

            public const int LicenseExpiringSoon = Base + 1;
            public const int LicenseInGracePeriod = Base + 2;
            public const int LicenseExpired = Base + 3;
            public const int RenewalGrantsLess = Base + 4;
        }
    }

    /// <summary>
    /// Range 9000-9139: misc - Discovery, Storage, Issuer, Session, RandomGenerator, the stand-in provider of
    /// user information, and the FAPI interaction identifier of UserInfo.
    /// </summary>
    public static class Misc
    {
        /// <summary>
        /// <c>Features/RequestObject/RequestObjectFetcher.cs</c> - JWT request object
        /// fetching, validation and binding for OpenID Connect authorization flows
        /// (sub-range 9000-9019).
        /// </summary>
        public static class RequestObjectFetcher
        {
            private const int Base = 9000;

            public const int InvalidToken = Base + 1;
            public const int SigningAlgorithmMismatch = Base + 2;
            public const int ParametersOutsideRequestObjectIgnored = Base + 3;
            public const int RefusedByProfile = Base + 4;
        }

        /// <summary>
        /// <c>Features/Storages/CompositeBinarySerializer.cs</c> - Protocol Buffers /
        /// JSON fallback binary serializer (sub-range 9020-9039).
        /// </summary>
        public static class CompositeBinarySerializer
        {
            private const int Base = 9020;

            public const int ProtobufSerializeFallback = Base + 1;
            public const int ProtobufDeserializeFallback = Base + 2;
        }

        /// <summary>
        /// <c>Features/UserInfo/UserClaimsProvider.cs</c> - retrieval of user claims
        /// for an authentication session (sub-range 9040-9059).
        /// </summary>
        public static class UserClaimsProvider
        {
            private const int Base = 9040;

            public const int UserClaimsNotFound = Base + 1;
        }

        /// <summary>
        /// <c>Common/Interfaces/AuthServiceKeysProviderExtensions.cs</c> - assembly of the public
        /// JWKS key set, including the last-resort strip of any private material a provider mistakenly
        /// hands in before it is published (sub-range 9060-9079).
        /// </summary>
        public static class AuthServiceKeysProvider
        {
            private const int Base = 9060;

            public const int PrivateKeyStrippedFromPublishedSet = Base + 1;
        }

        /// <summary>
        /// <c>Features/ExternalKeys/ExternalKeysProvider.cs</c> - what the published key set does when the
        /// custodian cannot be asked for it (sub-range 9080-9099).
        /// </summary>
        public static class ExternalKeysProvider
        {
            private const int Base = 9080;

            public const int ServingLastKnownKeys = Base + 1;
        }

        /// <summary>
        /// <c>Features/UserInfo/NoUserInfoProvider.cs</c> - the stand-in for a host that registered no provider of
        /// user information (sub-range 9100-9119).
        /// </summary>
        public static class NoUserInfoProvider
        {
            private const int Base = 9100;

            public const int NoProviderRegistered = Base + 1;
        }

        /// <summary>
        /// <c>Endpoints/UserInfo/FapiInteractionIdResolver.cs</c> - the FAPI 1.0 interaction identifier a protected
        /// resource answers with and logs (sub-range 9120-9139).
        /// </summary>
        public static class FapiInteractionIdResolver
        {
            private const int Base = 9120;

            public const int InteractionIdAnswered = Base + 1;
            public const int MalformedInteractionIdReplaced = Base + 2;
        }
    }

    /// <summary>
    /// Range 10000-10099: <c>Features/DPoP</c> + DPoP-aware endpoint validators per
    /// RFC 9449.
    /// </summary>
    public static class DPoP
    {
        /// <summary>
        /// <c>Endpoints/UserInfo/Validation/DPoPUserInfoValidator.cs</c> - RFC 9449 section 7
        /// resource-server enforcement on the UserInfo endpoint (sub-range 10000-10019).
        /// </summary>
        public static class DPoPUserInfoValidator
        {
            private const int Base = 10000;

            public const int NonceChallengeIssued = Base + 1;
            public const int ProofRequiredButMissing = Base + 2;
            public const int ProofKeyMismatch = Base + 3;
            public const int ProofRejected = Base + 4;
            public const int SchemeBindingMismatch = Base + 5;
        }

        /// <summary>
        /// <c>Endpoints/Token/Validation/DPoPTokenEndpointValidator.cs</c> and
        /// <c>DPoPBindingValidator.cs</c> beside it - RFC 9449 section 5 token-endpoint proof and binding
        /// (sub-range 10020-10039). The two report under one range because they are one check split
        /// around grant resolution.
        /// </summary>
        public static class DPoPTokenEndpointValidator
        {
            private const int Base = 10020;

            public const int NonceChallengeIssued = Base + 1;
            public const int ProofRequiredButMissing = Base + 2;
            public const int ProofKeyMismatch = Base + 3;
            public const int ProofRejected = Base + 4;
            public const int CertificateRequiredButMissing = Base + 5;
        }
    }

    /// <summary>
    /// Range 10100-10199: <c>Features/Tokens/Revocation</c> - subject- and session-level
    /// revocation cutoffs, written by a host and enforced on every validated token, on every
    /// authentication session the authorization endpoint considers reusing, and on the session
    /// behind every grant redeemed at the token endpoint.
    /// </summary>
    public static class Revocation
    {
        /// <summary>
        /// <c>Features/Tokens/Revocation/TokenRevoker.cs</c> - the write side, so an operator
        /// can answer whether a suspension was requested at all (sub-range 10100-10119).
        /// </summary>
        public static class TokenRevoker
        {
            private const int Base = 10100;

            public const int CutoffRecorded = Base + 1;
        }

        /// <summary>
        /// <c>Features/Tokens/Revocation/RevocationCutoffChecker.cs</c> - the read side,
        /// so a refusal is distinguishable from a token that simply expired, and a subject that
        /// could not be resolved is distinguishable from one that was revoked
        /// (sub-range 10120-10139).
        /// </summary>
        public static class RevocationCutoffChecker
        {
            private const int Base = 10120;

            public const int TokenRefusedByCutoff = Base + 1;
            public const int SubjectCouldNotBeResolved = Base + 2;
            public const int SessionRefusedByCutoff = Base + 3;
            public const int GrantRefusedByCutoff = Base + 4;
        }
    }

    /// <summary>
    /// Range 10200-10299: <c>Endpoints/Token/Grants</c> and
    /// <c>Features/BackChannelAuthentication</c> - what the CIBA grant refuses when the stored
    /// request no longer matches what may be issued.
    /// </summary>
    /// <remarks>
    /// A range of its own rather than a corner of the device one. CIBA is not the device flow, and
    /// the Device range 7000-7099 is fully allocated - partly to a back-channel logout sender that
    /// is not the device flow either, and whose numbers cannot move without changing ids an
    /// operator may already alert on.
    /// </remarks>
    public static class Ciba
    {
        /// <summary>
        /// <c>Endpoints/Token/Grants/BackChannelAuthenticationGrantHandler.cs</c> - what the token
        /// endpoint refuses when the stored grant is not one the deployment will issue
        /// (sub-range 10200-10219).
        /// </summary>
        public static class BackChannelAuthenticationGrantHandler
        {
            private const int Base = 10200;

            public const int GrantedAuthorizationDetailsRefused = Base;
        }
    }

    /// <summary>
    /// Range 10300-10399: <c>Features/LogoutNotification</c> and the storage it reads - which clients a
    /// session is known to have, and telling them when it ends.
    /// </summary>
    public static class LogoutNotification
    {
        /// <summary>
        /// <c>Features/Storages/SessionClientRegistry.cs</c> - a client the session could not record
        /// (sub-range 10300-10319).
        /// </summary>
        public static class SessionClientRegistry
        {
            private const int Base = 10300;

            public const int SessionClientsExhausted = Base;
        }

        /// <summary>
        /// <c>Features/LogoutNotification/BackChannelLogoutNotifier.cs</c> - a notification not sent
        /// (sub-range 10320-10339).
        /// </summary>
        public static class BackChannelLogoutNotifier
        {
            private const int Base = 10320;

            public const int LogoutTokenNotIssued = Base;
        }
    }

    /// <summary>
    /// Range 10400-10499: <c>Features/RateLimiting</c> - what a budget refuses. A window of its own rather
    /// than a number inside <see cref="ClientAuth"/>, whose range is allocated to its last id.
    /// </summary>
    public static class RateLimiting
    {
        /// <summary>
        /// <c>Features/ClientAuthentication/ThrottledClientAuthenticator.cs</c> - a source whose failed
        /// authentications are over budget (sub-range 10400-10419).
        /// </summary>
        public static class ThrottledClientAuthenticator
        {
            private const int Base = 10400;

            public const int SourceRefused = Base;
        }

        /// <summary>
        /// <c>Features/RateLimiting/UnnamedSourceNotice.cs</c> - a budget counted per address that is on
        /// while the server sees no address (sub-range 10420-10439).
        /// </summary>
        public static class UnnamedSourceNotice
        {
            private const int Base = 10420;

            public const int BudgetLeavesUncharged = Base;
        }
    }

    // 10500-10599 and 10800-10899 belong to the AspNetCore and SharedSignals LogEvents: the assemblies log into
    // one process, so an id must not repeat.

    /// <summary>
    /// Range 10600-10699: <c>Features/ClientInformation</c> - what the client stores do on their own, and the clients
    /// registered, replaced or removed at the registration endpoints.
    /// </summary>
    public static class ClientInformation
    {
        /// <summary>
        /// <c>Features/ClientInformation/ReloadableClientInfoStorage.cs</c> - a registration dropped because the
        /// settings came to configure its client id (sub-range 10600-10619).
        /// </summary>
        public static class ReloadableClientInfoStorage
        {
            private const int Base = 10600;

            public const int RegistrationEvicted = Base;
        }

        /// <summary>
        /// <c>Features/ClientIdMetadataDocuments</c> - a client resolved from the metadata document its identifier
        /// names, or refused (sub-range 10620-10659).
        /// </summary>
        public static class ClientIdMetadataDocuments
        {
            private const int Base = 10620;

            public const int IdentifierNotFetched = Base;
            public const int IdentifierNotAllowed = Base + 1;
            public const int IdentifierNamesAServer = Base + 2;
            public const int FetchFailed = Base + 3;
            public const int DocumentRefused = Base + 4;
            public const int HeldCopyServed = Base + 5;
            public const int ClientRefused = Base + 6;
            public const int LoopbackWithheld = Base + 7;
            public const int ClientResolved = Base + 8;
        }

        /// <summary>
        /// <c>Features/ClientInformation/IssuerClientSecretEncryptor.cs</c> - a client secret kept encrypted that no
        /// longer decrypts (sub-range 10660-10679).
        /// </summary>
        public static class ClientSecretEncryption
        {
            private const int Base = 10660;

            public const int SecretNotDecrypted = Base;
        }

        /// <summary>
        /// <c>Features/ClientInformation/ClientRegistrationsLog.cs</c> - a client registered, replaced or removed at
        /// the registration endpoints (sub-range 10680-10699).
        /// </summary>
        public static class ClientRegistrationsLog
        {
            private const int Base = 10680;

            public const int ClientRegistered = Base;
            public const int ClientUpdated = Base + 1;
            public const int ClientRemoved = Base + 2;
        }
    }

    /// <summary>
    /// Range 10700-10799: <c>Features/MultiTenancy</c> - what the server does with the tenants it reads and the
    /// changes of them it writes.
    /// </summary>
    public static class MultiTenancy
    {
        /// <summary>
        /// <c>Features/MultiTenancy/StoreTenantCatalog.cs</c> and <c>TenantCreations.cs</c>, logging under the
        /// catalog - tenants a reading leaves out, refused by the checks of the tenant list or not readied to be
        /// served, tenants gone from the store whose release failed, and released tenants whose closing failed
        /// (sub-range 10700-10719).
        /// </summary>
        public static class StoreTenantCatalog
        {
            private const int Base = 10700;

            public const int TenantsLeftOut = Base;
            public const int TenantNotOpened = Base + 1;
            public const int TenantNotReleased = Base + 2;
            public const int TenantNotClosed = Base + 3;
        }

        /// <summary>
        /// <c>Features/MultiTenancy/TenantManager.cs</c> - a change of the tenants written that this instance does
        /// not serve yet, and a change refused for a conflict told without the other tenants (sub-range
        /// 10720-10739).
        /// </summary>
        public static class TenantManager
        {
            private const int Base = 10720;

            public const int ChangeNotServedYet = Base;
            public const int ConflictToldWithoutTheOthers = Base + 1;
        }

        /// <summary>
        /// <c>Features/MultiTenancy/TenantCatalogRefreshService.cs</c> - a reading of the store of tenants that failed
        /// after startup (sub-range 10740-10759).
        /// </summary>
        public static class TenantCatalogRefreshService
        {
            private const int Base = 10740;

            public const int RefreshFailed = Base;
        }

        /// <summary>
        /// <c>Features/MultiTenancy/TrustedTenantIssuersWarning.cs</c> - a trusted issuer of the JWT bearer grant or
        /// of software statements that is a tenant this server serves (sub-range 10760-10779).
        /// </summary>
        public static class TrustedTenantIssuersWarning
        {
            private const int Base = 10760;

            public const int TrustedIssuerIsServedTenant = Base;
            public const int TrustedIssuersNotChecked = Base + 1;
        }

        /// <summary>
        /// <c>Common/Configuration/RefreshTokenReusePolicyCheck.cs</c> - a client of a tenant read whose refresh token
        /// reuse is not followed for every token (sub-range 10780-10799).
        /// </summary>
        public static class RefreshTokenReusePolicyCheck
        {
            private const int Base = 10780;

            public const int ReuseNotFollowed = Base;
        }
    }

    /// <summary>
    /// Range 10900-10999: <c>Features/Telemetry</c> - what the server records about the requests it serves.
    /// </summary>
    public static class Telemetry
    {
        /// <summary>
        /// <c>Features/Telemetry/OidcInstruments.cs</c> - a request an endpoint refused (sub-range 10900-10919).
        /// </summary>
        public static class OidcInstruments
        {
            private const int Base = 10900;

            public const int RequestRefused = Base;
        }
    }

    /// <summary>
    /// Range 11100-11199: <c>Features/Tokens</c>, a second window, because 5000-5099 is fully allocated.
    /// </summary>
    public static class TokenIssuance
    {
        /// <summary>
        /// <c>Features/Tokens/AccessTokenService.cs</c> - an access token not issued for what its audience
        /// publishes (sub-range 11100-11109).
        /// </summary>
        public static class AccessTokenService
        {
            private const int Base = 11100;

            public const int AudienceKeyRefused = Base;
        }

        /// <summary>
        /// <c>Features/Tokens/Formatters/ClientJwtFormatter.cs</c> - a JWT not issued to a client, signed or encrypted
        /// for it (sub-range 11110-11119).
        /// </summary>
        public static class ClientJwtFormatter
        {
            private const int Base = 11110;

            public const int JwtNotIssued = Base;
            public const int SigningKeyBelowTheFloor = Base + 1;
        }

        /// <summary>
        /// <c>Features/Tokens/IssuedTokensLog.cs</c> - the tokens the server hands out, at the token endpoint and
        /// through the front channel of the authorization endpoint (sub-range 11120-11129).
        /// </summary>
        public static class IssuedTokensLog
        {
            private const int Base = 11120;

            public const int TokensIssued = Base;
            public const int FrontChannelTokensIssued = Base + 1;
        }
    }

    /// <summary>
    /// Range 11000-11099: <c>Endpoints/Authorization</c>, a second window, because 2000-2099 is fully
    /// allocated.
    /// </summary>
    public static class AuthorizationConsent
    {
        /// <summary>
        /// <c>Endpoints/Authorization/ConsentConstraintEnforcer.cs</c> - what the consent backstop refuses as
        /// a protocol answer rather than a host defect (sub-range 11000-11009).
        /// </summary>
        public static class ConsentConstraintEnforcer
        {
            private const int Base = 11000;

            public const int GrantedAuthorizationDetailsRefused = Base;
        }
    }
}
