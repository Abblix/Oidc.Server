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
using System.Threading.Tasks;

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

using Microsoft.Extensions.Logging;

using Moq;

using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

// The proof is judged by DPoPTokenEndpointValidator, so each context carries the proof key that step would have left
public class DPoPBindingValidatorTests
{
    private const string ProofKeyThumbprint = "test-jkt-thumbprint";

    private static readonly DateTimeOffset IssuedAt = new(2026, 5, 8, 12, 0, 0, TimeSpan.Zero);

    private readonly DPoPBindingValidator _validator = new(Mock.Of<ILogger<DPoPBindingValidator>>());

    [Fact]
    public async Task ValidateAsync_MissingProofNothingBound_ReturnsNull()
    {
        var context = CreateContext(presentedThumbprint: null);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_CommittedMatchesProof_ReturnsNull()
    {
        var context = CreateContext(presentedThumbprint: ProofKeyThumbprint, committedThumbprint: ProofKeyThumbprint);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_CommittedMismatchesProof_ReturnsInvalidDPoPProof()
    {
        var context = CreateContext(
            presentedThumbprint: ProofKeyThumbprint,
            committedThumbprint: "different-committed-thumbprint");

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        AssertInvalidProof(error);
    }

    [Fact]
    public async Task ValidateAsync_CommittedButNoProof_ReturnsInvalidDPoPProof()
    {
        // RFC 9449 section 10: dpop_jkt committed at /authorize, then the code redeemed without a DPoP proof
        var context = CreateContext(
            presentedThumbprint: null,
            committedThumbprint: "committed-thumbprint-from-authorize");

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        AssertInvalidProof(error);
    }

    // RFC 8705 section 4: a certificate-bound grant is redeemed only with its certificate, which is asked for first when
    // a key binds the grant too
    [Theory]
    [InlineData(null)]
    [InlineData("committed-thumbprint-from-authorize")]
    public async Task ValidateAsync_CertBoundGrant_NonMtlsClient_NoCertificate_ReturnsInvalidGrant(
        string? committedThumbprint)
    {
        var context = CreateContext(
            presentedThumbprint: null,
            committedThumbprint: committedThumbprint,
            committedCertThumbprint: "committed-x5t-s256",
            tokenEndpointAuthMethod: ClientAuthenticationMethods.None);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_CertBoundGrant_NonMtlsClient_MatchingCertificate_ReturnsNull()
    {
        using var certificate = CreateCertificate();
        var context = CreateContext(
            presentedThumbprint: null,
            clientCertificate: certificate,
            committedCertThumbprint: CertThumbprint(certificate),
            tokenEndpointAuthMethod: ClientAuthenticationMethods.None);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }

    // Outside token exchange, a client authenticating with mutual TLS has already proved possession of the certificate
    // on this connection, so the binding check does not ask for it again
    [Fact]
    public async Task ValidateAsync_CertBoundGrant_MutualTlsClient_NoCertificate_ReturnsNull()
    {
        var context = CreateContext(
            presentedThumbprint: null,
            committedCertThumbprint: "committed-x5t-s256",
            tokenEndpointAuthMethod: ClientAuthenticationMethods.TlsClientAuth);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }

    /// <summary>
    /// A client that authenticates with mutual TLS refreshes over a renewed certificate, and exchanges a
    /// token only over the certificate that token is bound to.
    /// </summary>
    [Theory]
    [InlineData(GrantTypes.RefreshToken, null)]
    [InlineData(GrantTypes.TokenExchange, ErrorCodes.InvalidGrant)]
    public async Task ValidateAsync_CertBoundGrant_MutualTlsClient_AnotherCertificate(
        string grantType, string? expectedError)
    {
        using var certificate = CreateCertificate();
        var context = CreateContext(
            presentedThumbprint: null,
            clientCertificate: certificate,
            committedCertThumbprint: "committed-x5t-s256",
            tokenEndpointAuthMethod: ClientAuthenticationMethods.TlsClientAuth,
            grantType: grantType);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(expectedError, error?.Error);
    }

    private static TokenValidationContext CreateContext(
        string? presentedThumbprint,
        string? committedThumbprint = null,
        X509Certificate2? clientCertificate = null,
        string? committedCertThumbprint = null,
        string? tokenEndpointAuthMethod = null,
        string? grantType = null)
    {
        var clientRequest = new ClientRequest { ClientCertificate = clientCertificate };
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null)
        {
            ProofKeyThumbprint = committedThumbprint,
            CertificateSha256Thumbprint = committedCertThumbprint,
        };
        var authSession = new AuthSession("user-1", "session-1", IssuedAt, "local");
        return new TokenValidationContext(new TokenRequest { GrantType = grantType! }, clientRequest)
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId)
            {
                TokenEndpointAuthMethod = tokenEndpointAuthMethod!,
            },
            AuthorizedGrant = new AuthorizedGrant(authSession, authContext),
            ProofKeyThumbprint = presentedThumbprint,
        };
    }

    private static string CertThumbprint(X509Certificate2 certificate)
        => Base64Url.EncodeToString(SHA256.HashData(certificate.RawData));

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

    private static void AssertInvalidProof(OidcError? error)
    {
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidDPoPProof, error.Error);
    }
}
