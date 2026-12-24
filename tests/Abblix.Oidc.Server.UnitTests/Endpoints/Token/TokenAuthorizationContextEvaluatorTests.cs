// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

// RFC 8705 section 4: a refresh neither drops the certificate binding nor rebinds it to another certificate.
public class TokenAuthorizationContextEvaluatorTests
{
    private const string OriginalThumbprint = "original-cert-thumbprint";

    private static readonly TokenAuthorizationContextEvaluator Evaluator = new();

    [Fact]
    public void Refresh_WithoutClientCertificate_PreservesOriginalCertificateBinding()
    {
        // RFC 8705 section 4 keeps the refreshed token bound to the original certificate when none is re-presented.
        var request = CreateRefreshRequest(
            boundThumbprint: OriginalThumbprint,
            clientCertificate: null,
            authMethod: ClientAuthenticationMethods.None);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Equal(OriginalThumbprint, result.CertificateSha256Thumbprint);
    }

    [Fact]
    public void Refresh_WithDifferentClientCertificate_DoesNotRebindToNewCertificate()
    {
        // A rotated certificate is presented on refresh. The token must stay bound to the
        // ORIGINAL certificate (RFC 8705 section 4) rather than silently rebinding to the new one.
        using var rotatedCertificate = CreateCertificate();
        var request = CreateRefreshRequest(
            boundThumbprint: OriginalThumbprint,
            clientCertificate: rotatedCertificate,
            authMethod: ClientAuthenticationMethods.None);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Equal(OriginalThumbprint, result.CertificateSha256Thumbprint);
    }

    // RFC 8705 section 7.1: a refresh token of a client using mutual TLS is bound by way of the client ID, while a
    // token exchange carries the binding of the token exchanged.
    [Theory]
    [InlineData(GrantTypes.TokenExchange, OriginalThumbprint)]
    [InlineData(GrantTypes.RefreshToken, null)]
    public void BoundGrantOfAMutualTlsClient_KeepsItsCertificateOnlyInATokenExchange(string grantType, string? expected)
    {
        using var certificate = CreateCertificate();
        var request = CreateRefreshRequest(
            boundThumbprint: OriginalThumbprint,
            clientCertificate: certificate,
            grantType: grantType);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Equal(expected, result.CertificateSha256Thumbprint);
    }

    // RFC 8705 section 3.4 (the flag defaults to false) and FAPI 1.0 Part 2 section 5.2.2 ("shall only issue
    // sender-constrained access tokens"): mutual-TLS authentication alone binds nothing.
    [Theory]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, null, false)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, false, null, false)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, ClientSecurityProfile.Fapi2, false)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, true, null, true)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, true, null, true)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, ClientSecurityProfile.Fapi1Advanced, true)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false, ClientSecurityProfile.Fapi1Advanced, true)]
    public void InitialIssuance_WithClientCertificate_BindsOnlyWhenRegisteredOrRequiredByTheProfile(
        string authMethod, bool certificateBoundAccessTokens, ClientSecurityProfile? securityProfile, bool bound)
    {
        using var certificate = CreateCertificate();
        var request = CreateRefreshRequest(
            boundThumbprint: null,
            clientCertificate: certificate,
            authMethod: authMethod,
            certificateBoundAccessTokens: certificateBoundAccessTokens,
            securityProfile: securityProfile);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Equal(
            bound ? Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)) : null,
            result.CertificateSha256Thumbprint);
    }

    // A client naming no profile is held to its tenant's default.
    [Fact]
    public void InitialIssuance_UnderTenantDefaultFapi1Advanced_BindsToPresentedCertificate()
    {
        using var certificate = CreateCertificate();
        var request = CreateRefreshRequest(boundThumbprint: null, clientCertificate: certificate);
        var tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant();

        var result = Evaluator.EvaluateAuthorizationContext(tenant, request);

        Assert.Equal(
            Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)),
            result.CertificateSha256Thumbprint);
    }

    // RFC 8705 section 3.4 leaves this "at the authorization server's discretion"; a profile requiring a sender
    // constraint refuses the request before this step.
    [Fact]
    public void InitialIssuance_RegisteredForBindingWithoutCertificate_DoesNotBind()
    {
        var request = CreateRefreshRequest(
            boundThumbprint: null,
            clientCertificate: null,
            certificateBoundAccessTokens: true);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Null(result.CertificateSha256Thumbprint);
    }

    [Fact]
    public void GrantWithoutResources_RequestedResourceIsNotAddedToAudience()
    {
        // RFC 8707 section 2.2 anti-escalation: a grant with no resource must not gain one at the token endpoint,
        // so the requested one is dropped from aud.
        var request = CreateResourceRequest(
            grantResources: null,
            requestedResources: [new Uri("https://api.example/c")]);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.True(result.Resources is null or { Length: 0 });
    }

    [Fact]
    public void RequestedResourceNotInGrant_IsDroppedByIntersection()
    {
        // Grant authorized A and B; the request asks for C (registered but never granted). The
        // intersection is empty - C cannot be escalated into the token's audience.
        var request = CreateResourceRequest(
            grantResources: [new Uri("https://api.example/a"), new Uri("https://api.example/b")],
            requestedResources: [new Uri("https://api.example/c")]);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Empty(result.Resources!);
    }

    [Fact]
    public void RequestedResourceSubsetOfGrant_IsNarrowedToIntersection()
    {
        // A request for a subset of the granted resources narrows the audience to that subset.
        var a = new Uri("https://api.example/a");
        var request = CreateResourceRequest(
            grantResources: [a, new Uri("https://api.example/b")],
            requestedResources: [a]);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Equal([a], result.Resources!);
    }

    private static ValidTokenRequest CreateResourceRequest(Uri[]? grantResources, Uri[] requestedResources)
    {
        var fixedTime = DateTimeOffset.Parse("2026-01-01T00:00:00Z", CultureInfo.InvariantCulture);
        var session = new AuthSession("user-123", "session-456", fixedTime, "local");
        var context = new AuthorizationContext("test-client", [TestConstants.DefaultScope], null)
        {
            Resources = grantResources,
        };
        var grant = new AuthorizedGrant(session, context);
        var clientInfo = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        };

        return new ValidTokenRequest(
            new TokenRequest(),
            grant,
            clientInfo,
            [],
            Array.ConvertAll(requestedResources, resource => new ResourceDefinition(resource)));
    }

    // RFC 8705 section 3.4: the flag binds the token to the certificate whatever method authenticates.
    [Fact]
    public void InitialIssuance_NonMtlsAuthWithBindingFlag_BindsToPresentedCertificate()
    {
        using var certificate = CreateCertificate();
        var expectedThumbprint = Base64Url.EncodeToString(SHA256.HashData(certificate.RawData));
        var request = CreateRefreshRequest(
            boundThumbprint: null,
            clientCertificate: certificate,
            authMethod: ClientAuthenticationMethods.PrivateKeyJwt,
            certificateBoundAccessTokens: true);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Equal(expectedThumbprint, result.CertificateSha256Thumbprint);
    }

    // RFC 8705 section 3.4: without the flag a certificate binds nothing for a client not using mutual TLS.
    [Fact]
    public void InitialIssuance_NonMtlsAuthWithoutBindingFlag_DoesNotBind()
    {
        using var certificate = CreateCertificate();
        var request = CreateRefreshRequest(
            boundThumbprint: null,
            clientCertificate: certificate,
            authMethod: ClientAuthenticationMethods.PrivateKeyJwt,
            certificateBoundAccessTokens: false);

        var result = Evaluator.EvaluateAuthorizationContext(SingleIssuer.Tenant, request);

        Assert.Null(result.CertificateSha256Thumbprint);
    }

    private static ValidTokenRequest CreateRefreshRequest(
        string? boundThumbprint,
        X509Certificate2? clientCertificate,
        string authMethod = ClientAuthenticationMethods.TlsClientAuth,
        bool certificateBoundAccessTokens = false,
        ClientSecurityProfile? securityProfile = null,
        string grantType = GrantTypes.RefreshToken)
    {
        var fixedTime = DateTimeOffset.Parse("2026-01-01T00:00:00Z", CultureInfo.InvariantCulture);
        var session = new AuthSession("user-123", "session-456", fixedTime, "local");
        var context = new AuthorizationContext("test-client", [TestConstants.DefaultScope], null)
        {
            CertificateSha256Thumbprint = boundThumbprint,
        };
        var grant = new AuthorizedGrant(session, context);
        var clientInfo = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = authMethod,
            TlsClientCertificateBoundAccessTokens = certificateBoundAccessTokens,
            SecurityProfile = securityProfile,
        };

        return new ValidTokenRequest(
            new TokenRequest { GrantType = grantType },
            grant,
            clientInfo,
            [],
            [],
            clientCertificate);
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Test Client",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var notBefore = DateTimeOffset.Parse("2025-01-01T00:00:00Z", CultureInfo.InvariantCulture);
        var notAfter = DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture);
        return request.CreateSelfSigned(notBefore, notAfter);
    }
}
