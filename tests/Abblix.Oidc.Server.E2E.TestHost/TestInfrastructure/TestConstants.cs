// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;

namespace Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;

// The same ids across tests keep LicenseChecker's static known issuers and client ids small.
public static class TestConstants
{
    public const string Issuer = "https://auth.example.com";

    public static readonly Uri IssuerUri = new(Issuer);

    public const string ConfidentialClientId = "e2e-confidential";

    public const string IdTokenRarClientId = "e2e-idtoken-rar";

    // An empty allowlist rejects every RAR request.
    public const string EmptyAllowlistClientId = "e2e-empty-allowlist";

    // A null allowlist: only the per-type validator gates.
    public const string UnrestrictedClientId = "e2e-unrestricted";

    public const string DPoPRequiredClientId = "e2e-dpop-required";

    public const string DPoPOpportunisticClientId = "e2e-dpop-opportunistic";

    public const string DPoPPublicClientId = "e2e-dpop-public";

    public const string ClientCredentialsClientId = "e2e-client-credentials";

    // Its requests naming no scope are served with its default scope (RFC 6749 section 3.3).
    public const string DefaultScopeClientId = "e2e-default-scope";

    // Its requests naming no scope are refused with invalid_scope (RFC 6749 section 3.3).
    public const string ScopeRequiredClientId = "e2e-scope-required";

    // Its default scope is one only ApiResource declares, and its allowed scopes are wider than that.
    public const string DefaultResourceScopeClientId = "e2e-default-resource-scope";

    public const string ClientSecretBasicClientId = "e2e-client-secret-basic";

    public const string ClientSecretJwtClientId = "e2e-client-secret-jwt";

    // Long enough to be an HS256 key (RFC 7518 section 3.2), which ConfidentialClientSecret is not.
    public const string ClientSecretJwtSecret = "e2e-client-secret-jwt-0123456789abcdefghij";

    // Its host also grants it the PAR endpoint URL as assertion audience (RFC 9126 section 2, replaced by
    // RFC 10070 section 5).
    public const string PushedAuthorizationRequestAudienceClientId = "e2e-client-secret-jwt-par-audience";

    public const string NoneResponseTypeClientId = "e2e-none-response-type";

    public const string ResponseModePinnedClientId = "e2e-response-mode-pinned";

    public const string ConfidentialClientSecret = "e2e-secret";

    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test resource indicator shared by resource-indicator scenarios; not a deployment URL.")]
    public const string ApiResource = "https://api.example.com/orders";

    // Only ApiResource declares this scope, so asking for it names that resource too.
    public const string ApiScope = "orders.read";

    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test resource indicator shared by resource-indicator scenarios; not a deployment URL.")]
    public const string OtherApiResource = "https://api.example.com/payments";

    public const string OtherApiScope = "payments.read";

    public const string ExchangeAudience = "https://api.example.com";

    public const string AllowedResourceClientId = "e2e-allowed-resource";

    public const string SingleResourceClientId = "e2e-single-resource";

    // Its default scope is one only ApiResource declares; offline access only when consent is asked for.
    public const string DefaultScopeCodeClientId = "e2e-default-scope-code";

    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test redirect_uri shared by every pre-seeded client; not a deployment URL.")]
    public const string RedirectUri = "https://client.example.com/cb";

    public const string PaymentInitiationType = "payment_initiation";

    // No validator is registered for this type.
    public const string AccountInformationType = "account_information";

    // Both test hosts mount the probe here, so the suites can compare what the two adapters answer.
    public const string EndpointResolverProbePath = "/test/oidc-endpoint";

    public const string RoutePrefixConfigKey = "OidcRoutePrefix";
}
