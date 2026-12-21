// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Serialization;

namespace Abblix.Oidc.Server.E2E.Tests.Model;

// Only the members the E2E tests read are declared.
public sealed record DiscoveryDocument
{
    [JsonPropertyName("issuer")]
    public Uri Issuer { get; init; } = null!;

    [JsonPropertyName("authorization_endpoint")]
    public Uri AuthorizationEndpoint { get; init; } = null!;

    [JsonPropertyName("token_endpoint")]
    public Uri TokenEndpoint { get; init; } = null!;

    [JsonPropertyName("registration_endpoint")]
    public Uri? RegistrationEndpoint { get; init; }

    [JsonPropertyName("pushed_authorization_request_endpoint")]
    public Uri? PushedAuthorizationRequestEndpoint { get; init; }

    [JsonPropertyName("introspection_endpoint")]
    public Uri? IntrospectionEndpoint { get; init; }

    [JsonPropertyName("revocation_endpoint")]
    public Uri? RevocationEndpoint { get; init; }

    [JsonPropertyName("device_authorization_endpoint")]
    public Uri? DeviceAuthorizationEndpoint { get; init; }

    [JsonPropertyName("backchannel_authentication_endpoint")]
    public Uri? BackChannelAuthenticationEndpoint { get; init; }

    [JsonPropertyName("end_session_endpoint")]
    public Uri? EndSessionEndpoint { get; init; }

    [JsonPropertyName("check_session_iframe")]
    public Uri? CheckSessionIframe { get; init; }

    [JsonPropertyName("userinfo_endpoint")]
    public Uri? UserInfoEndpoint { get; init; }

    [JsonPropertyName("jwks_uri")]
    public Uri JwksUri { get; init; } = null!;

    [JsonPropertyName("authorization_details_types_supported")]
    public string[]? AuthorizationDetailsTypesSupported { get; init; }

    [JsonPropertyName("grant_types_supported")]
    public string[]? GrantTypesSupported { get; init; }

    // RFC 9449 section 5.1: JWS algorithms the AS accepts for DPoP proofs
    [JsonPropertyName("dpop_signing_alg_values_supported")]
    public string[]? DPoPSigningAlgValuesSupported { get; init; }

    // RFC 9701 section 7: JWS algorithms the AS uses to sign JWT introspection responses
    [JsonPropertyName("introspection_signing_alg_values_supported")]
    public string[]? IntrospectionSigningAlgValuesSupported { get; init; }
}
