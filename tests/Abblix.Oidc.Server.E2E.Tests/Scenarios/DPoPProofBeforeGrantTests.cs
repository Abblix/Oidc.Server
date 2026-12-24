// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Security.Cryptography.X509Certificates;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A DPoP proof is judged before the grant is resolved, and the key or certificate of the grant after it.
/// </summary>
public class DPoPProofBeforeGrantTests(TestFactory factory) : DPoPTestBase(factory)
{
    private const string ClientId = "e2e-proof-before-grant";
    private const string CertificateClientId = "e2e-proof-before-grant-certificate";
    private const string AssertionIssuer = "https://idp.example.com";

    private static readonly RsaJsonWebKey SigningKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    private ClientInfo? _certificateClient;

    /// <summary>
    /// RFC 9449 section 8 has the client repeat the request with the nonce, so the host checks the password once.
    /// </summary>
    [Fact]
    public async Task A_password_is_checked_once_the_proof_carries_the_nonce()
    {
        var credentials = new CountingAuthenticator();
        await using var host = CreateHost(requireNonce: true, credentials);
        using var client = ClientOf(host);
        using var key = new DPoPProofGenerator();
        Dictionary<string, string> grant = new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.Password,
            [TokenRequest.Parameters.Username] = "alice",
            [TokenRequest.Parameters.Password] = "password",
        };

        var nonce = await ChallengeAsync(client, grant, key);
        Assert.Equal(0, credentials.Checks);

        using var granted = await SendAsync(client, grant, key, nonce);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
        Assert.Equal(1, credentials.Checks);
    }

    /// <summary>
    /// This server grants an assertion once, as RFC 7523 section 3 allows, so the request asked for a nonce
    /// leaves it for the retry.
    /// </summary>
    [Fact]
    public async Task An_assertion_is_granted_when_repeated_with_the_nonce()
    {
        await using var host = CreateHost(requireNonce: true);
        using var client = ClientOf(host);
        using var key = new DPoPProofGenerator();
        var discovery = await FetchDiscoveryAsync(client);
        Dictionary<string, string> grant = new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.JwtBearer,
            [TokenRequest.Parameters.Assertion] =
                await AssertionAsync(host, AssertionIssuer, "e2e-subject", discovery.TokenEndpoint.OriginalString),
        };

        var nonce = await ChallengeAsync(client, grant, key);
        using var granted = await SendAsync(client, grant, key, nonce);

        await AssertAnsweredAsync(granted);
    }

    /// <summary>
    /// A proof of another key is asked for the nonce first, then refused, and the code stays for the key it is bound to.
    /// </summary>
    [Fact]
    public async Task The_key_of_a_grant_is_compared_once_the_proof_carries_the_nonce()
    {
        await using var host = CreateHost(requireNonce: true);
        using var client = ClientOf(host);
        using var key = new DPoPProofGenerator();
        using var anotherKey = new DPoPProofGenerator();
        var (verifier, challenge) = GeneratePkcePair();
        var request = CodeFlowParameters(ClientId, challenge);
        request[AuthorizationRequest.Parameters.DpopJkt] = key.Thumbprint;
        Dictionary<string, string> grant = new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] =
                await AuthorizeAndExtractCodeAsync(client, await FetchDiscoveryAsync(client), request),
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
        };

        var nonce = await ChallengeAsync(client, grant, anotherKey);
        using var refused = await SendAsync(client, grant, anotherKey, nonce);
        Assert.Equal(ErrorCodes.InvalidDPoPProof, await ErrorResponseReader.ErrorCodeOf(refused));

        using var granted = await SendAsync(client, grant, key, nonce);
        await AssertAnsweredAsync(granted);
    }

    /// <summary>
    /// FAPI 2.0 section 5.3.2.1 has every token sender-constrained. What meets it is judged by the registration of the
    /// client, so the certificate the token exchanged is bound to does not, and such a client sends a proof.
    /// </summary>
    [Theory]
    [InlineData(false, false, ErrorCodes.InvalidDPoPProof)]
    [InlineData(false, true, null)]
    [InlineData(true, false, null)]
    public async Task A_client_held_to_FAPI_is_judged_by_its_registration(
        bool registeredForBinding, bool sendsProof, string? expectedError)
    {
        await using var host = CreateHost();
        using var certificate = Authority.Issue("CN=client");
        using var client = ClientOf(host, certificate);
        using var key = new DPoPProofGenerator();
        var discovery = await FetchDiscoveryAsync(client);
        var subject = await DriveParAuthorizeTokenAsync(
            client, discovery, CertificateClientId, parProof: null, tokenProof: null);

        _certificateClient!.SecurityProfile = ClientSecurityProfile.Fapi2;
        _certificateClient.TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt;
        _certificateClient.Jwks = new JsonWebKeySet([SigningKey.Sanitize(includePrivateKeys: false)]);
        _certificateClient.TlsClientCertificateBoundAccessTokens = registeredForBinding;

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
                [TokenRequest.Parameters.SubjectToken] =
                    subject[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>(),
                [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] =
                    await AssertionAsync(host, CertificateClientId, CertificateClientId, discovery.Issuer.OriginalString),
            },
            sendsProof ? key.BuildProof(HttpMethods.Post, discovery.TokenEndpoint) : null);

        Assert.Equal(expectedError, await ErrorResponseReader.ErrorCodeOf(response));
        Assert.Equal(expectedError is null ? HttpStatusCode.OK : HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Sends the grant with a proof that has no nonce and returns the one the server asks for.</summary>
    private static async Task<string> ChallengeAsync(
        HttpClient client, Dictionary<string, string> grant, DPoPProofGenerator key)
    {
        using var response = await SendAsync(client, grant, key, nonce: null);
        Assert.Equal(ErrorCodes.UseDPoPNonce, await ErrorResponseReader.ErrorCodeOf(response));
        return response.Headers.GetValues(HttpRequestHeaders.DPoPNonce).Single();
    }

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client, Dictionary<string, string> grant, DPoPProofGenerator key, string? nonce)
    {
        var endpoint = (await FetchDiscoveryAsync(client)).TokenEndpoint;
        return await FormPostHelpers.PostFormAsync(
            client,
            endpoint,
            new Dictionary<string, string>(grant)
            {
                [ClientRequest.Parameters.ClientId] = ClientId,
                [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            },
            key.BuildProof(HttpMethods.Post, endpoint, nonce: nonce));
    }

    private static async Task<string> AssertionAsync(
        WebApplicationFactory<Program> host, string issuer, string subject, string audience)
    {
        var now = TimeProvider.System.GetUtcNow();
        return await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.PS256, KeyId = SigningKey.KeyId },
                Payload =
                {
                    JwtId = Guid.NewGuid().ToString("N"),
                    Issuer = issuer,
                    Subject = subject,
                    Audiences = [audience],
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            SigningKey);
    }

    private static HttpClient ClientOf(WebApplicationFactory<Program> host, X509Certificate2? certificate = null)
        => new(host.Server.CreateHandler(context => context.Connection.ClientCertificate = certificate))
        {
            BaseAddress = TestServerAddress.BaseAddress,
        };

    private WebApplicationFactory<Program> CreateHost(
        bool requireNonce = false, CountingAuthenticator? credentials = null)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IUserCredentialsAuthenticator>(credentials ?? new CountingAuthenticator());
            services.Decompose<IAuthorizationGrantHandler>()
                .AddLast(ServiceDescriptor.Singleton<IAuthorizationGrantHandler, PasswordGrantHandler>());
            services.Decorate<IJwtBearerIssuerProvider, InlineKeyIssuerProvider>();
            services.PostConfigure<OidcOptions>(options =>
            {
                options.DPoP.Nonce.RequireAtTokenEndpoint = requireNonce;
                options.JwtBearer = new JwtBearerOptions
                {
                    TrustedIssuers =
                        [new TrustedIssuer { Issuer = AssertionIssuer, JwksUri = new Uri(AssertionIssuer + "/jwks") }],
                };
                var secretClient = options.Clients.Single(c => c.ClientId == TestConstants.DPoPOpportunisticClientId);
                // One instance for IOptions and IOptionsMonitor, which each run this
                _certificateClient ??= secretClient with
                {
                    ClientId = CertificateClientId,
                    TlsClientCertificateBoundAccessTokens = true,
                };
                options.Clients =
                [
                    .. options.Clients,
                    _certificateClient,
                    secretClient with
                    {
                        ClientId = ClientId,
                        AllowedGrantTypes =
                            [GrantTypes.AuthorizationCode, GrantTypes.Password, GrantTypes.JwtBearer],
                    },
                ];
            });
        }));

    private sealed class CountingAuthenticator : IUserCredentialsAuthenticator
    {
        public int Checks { get; private set; }

        public Task<Result<AuthorizedGrant, OidcError>> ValidateAsync(
            string userName, string password, AuthorizationContext context)
        {
            Checks++;
            return Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(
                new AuthSession(userName, Guid.NewGuid().ToString("N"), TimeProvider.System.GetUtcNow(), "local"), context));
        }
    }

    /// <summary>
    /// The library's own provider with the assertion key held in memory in place of the issuer's JWKS URI.
    /// </summary>
    private sealed class InlineKeyIssuerProvider(IJwtBearerIssuerProvider inner) : IJwtBearerIssuerProvider
    {
        public JwtBearerOptions Options => inner.Options;

        public Task<bool> IsTrustedIssuerAsync(string issuer) => inner.IsTrustedIssuerAsync(issuer);

        public Task<TrustedIssuer?> GetTrustedIssuerAsync(string issuer) => inner.GetTrustedIssuerAsync(issuer);

        public IAsyncEnumerable<JsonWebKey> GetSigningKeysAsync(string issuer)
            => new JsonWebKey[] { SigningKey.Sanitize(includePrivateKeys: false) }.ToAsyncEnumerable();

        public Task<bool> IsReplayedAsync(string jti, DateTimeOffset? expiresAt) => inner.IsReplayedAsync(jti, expiresAt);
    }
}
