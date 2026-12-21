// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// The checks of a dynamic client registration that judge the client's metadata rather than the request carrying it.
/// </summary>
internal static class ClientRegistrationMetadataChecks
{
    /// <summary>
    /// The metadata checks of a dynamic registration, in the order the pipeline runs them: the software statement
    /// step first, since the metadata a trusted statement carries replaces the request's (RFC 7591 section 3.1.1) and
    /// every check after it judges the values the client is registered with, then <see cref="MetadataDocument"/>.
    /// </summary>
    public static ServiceDescriptor[] CreateRegistrationChecks() =>
    [
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, SoftwareStatementValidator>(),
        ..MetadataDocument,
    ];

    /// <summary>
    /// The checks a client resolved from its metadata document is judged by (<c>ClientIdMetadataDocumentValidator</c>),
    /// which every registration runs too, so a check added here judges both. A document is the client's own
    /// assertion under rules its reader fixes, so a <c>software_statement</c> it carries is neither validated nor
    /// applied.
    /// </summary>
    public static readonly ServiceDescriptor[] MetadataDocument =
    [
        // On the registered values, a trusted statement's included, and before any check that fetches, so an unlisted
        // grant or resource costs no fetch.
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, HostGrantedMetadataValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, RedirectUrisValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, PostLogoutRedirectUrisValidator>(),
        // Before the consistency check, so an unsupported type reads as such. Scoped, as these consume the scoped
        // IdTokenResponseBuilder once EnableImplicitFlow() is called.
        ServiceDescriptor.Scoped<IClientRegistrationContextValidator, SupportedResponseTypeValidator>(),
        ServiceDescriptor.Scoped<IClientRegistrationContextValidator, SupportedGrantTypeValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, GrantTypeValidator>(),
        // After the response and grant type gates, so their refusal is reported ahead of a profile's.
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, SecurityProfileValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, ScopeValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, InitiateLoginUriValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, OfflineAccessValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, BackChannelLogoutUriValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, JwksUriValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, StoredUriValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, BackChannelAuthenticationValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, SigningAlgorithmsValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, SignedResponseAlgorithmsValidator>(),
        // After the check that a named algorithm is one this server supports at all, so a profile's narrower
        // refusal is not reported for an algorithm the server cannot sign with in any case
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, ProfileSigningKeysValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, EncryptedResponseAlgorithmsValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, TokenEndpointAuthMethodValidator>(),
        // After the method is known to be one this server supports, so an unsupported method is reported as such
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, ConfidentialGrantTypeValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, PkceOptOutValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, CredentialsValidator>(),
        // After the keys and the method are known to agree, and the URIs it reads have passed their own checks: it
        // fetches, and judges the sector by all of them
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, SubjectTypeValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, TlsClientAuthValidator>(),
        ServiceDescriptor.Singleton<IClientRegistrationContextValidator, AuthorizationDetailsTypesValidator>(),
    ];
}
