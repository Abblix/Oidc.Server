// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Each test runs on its own host: a cutoff is state the whole host shares and every test signs in the same user,
// so one written on the shared factory would fail unrelated suites.
public class SubjectRevocationTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task Revoking_a_subject_stops_the_refresh_tokens_already_issued()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
        var subject = SubjectOf(tokens);

        // The token works before the revocation. Without this the test would pass against a server that
        // refuses every refresh, which is the failure a one-sided assertion cannot tell apart.
        var beforeRevocation = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            beforeRevocation.IsSuccessStatusCode,
            $"the refresh token should work before the revocation, got {(int)beforeRevocation.StatusCode}");
        var rotated = (await ReadJsonAsync(beforeRevocation))[TokenResponse.Parameters.RefreshToken]!
            .GetValue<string>();

        await RevokerOf(host).RevokeSubjectAsync(
            TestTenant.Of(host.Services),
            subject, cancellationToken: TestContext.Current.CancellationToken);

        var afterRevocation = await RefreshAsync(client, discovery, rotated);
        await AssertInvalidGrantAsync(afterRevocation);
    }

    // This lets a revoked user sign in again with nothing to clean up: the record stays and newer tokens pass it.
    [Fact]
    public async Task A_cutoff_older_than_the_token_leaves_it_working()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
        var subject = SubjectOf(tokens);

        var anHourAgo = ClockOf(host).GetUtcNow().AddHours(-1);
        await RevokerOf(host).RevokeSubjectAsync(TestTenant.Of(host.Services), subject, anHourAgo, TestContext.Current.CancellationToken);

        var response = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            response.IsSuccessStatusCode,
            $"a cutoff older than the token should not refuse it, got {(int)response.StatusCode}");
    }

    // A cutoff key that collided would sign out users nobody asked about, unseen with a single user.
    [Fact]
    public async Task Revoking_another_subject_leaves_this_one_alone()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

        await RevokerOf(host).RevokeSubjectAsync(
            TestTenant.Of(host.Services),
            $"somebody-else-{Guid.NewGuid():N}",
            cancellationToken: TestContext.Current.CancellationToken);

        var response = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            response.IsSuccessStatusCode,
            $"another subject's revocation should not refuse this token, got {(int)response.StatusCode}");
    }

    [Fact]
    public async Task Revoking_a_subject_at_a_client_stops_that_clients_refresh_tokens()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

        var beforeRevocation = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            beforeRevocation.IsSuccessStatusCode,
            $"the refresh token should work before the revocation, got {(int)beforeRevocation.StatusCode}");
        var rotated = (await ReadJsonAsync(beforeRevocation))[TokenResponse.Parameters.RefreshToken]!
            .GetValue<string>();

        await RevokerOf(host).RevokeSubjectAtClientAsync(
            TestTenant.Of(host.Services),
            SubjectOf(tokens),
            TestConstants.ConfidentialClientId,
            cancellationToken: TestContext.Current.CancellationToken);

        var afterRevocation = await RefreshAsync(client, discovery, rotated);
        await AssertInvalidGrantAsync(afterRevocation);
    }

    // The cutoff names the user and client pair: reaching further signs the user out of clients not withdrawn from.
    [Fact]
    public async Task Revoking_a_subject_at_another_client_leaves_this_clients_tokens_alone()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

        await RevokerOf(host).RevokeSubjectAtClientAsync(
            TestTenant.Of(host.Services),
            SubjectOf(tokens),
            $"another-client-{Guid.NewGuid():N}",
            cancellationToken: TestContext.Current.CancellationToken);

        var response = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            response.IsSuccessStatusCode,
            $"a revocation at another client should not refuse this token, got {(int)response.StatusCode}");
    }

    // Both halves on one host: "stopped working" is otherwise indistinguishable from a host that refuses everything.
    [Fact]
    public async Task Ending_a_session_revokes_its_tokens_by_default()
    {
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

        var beforeLogout = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            beforeLogout.IsSuccessStatusCode,
            $"the refresh token should work before the logout, got {(int)beforeLogout.StatusCode}");
        var rotated = (await ReadJsonAsync(beforeLogout))[TokenResponse.Parameters.RefreshToken]!
            .GetValue<string>();

        await EndSessionAsync(client, discovery, idToken);

        var afterLogout = await RefreshAsync(client, discovery, rotated);
        await AssertInvalidGrantAsync(afterLogout);
    }

    // Control for Ending_a_session_revokes_its_tokens_by_default: logout must not break refresh otherwise.
    [Fact]
    public async Task Ending_a_session_leaves_its_tokens_alone_when_the_option_is_off()
    {
        await using var host = Factory.WithSessionLogout(options => options.RevokeSessionTokensOnLogout = false);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

        await EndSessionAsync(client, discovery, idToken);

        var afterLogout = await RefreshAsync(client, discovery, refreshToken);
        Assert.True(
            afterLogout.IsSuccessStatusCode,
            $"a logout should not revoke tokens with the option off, got {(int)afterLogout.StatusCode}");
    }

    // A cutoff compares issue times and every new authorization stamps a fresh one, so a surviving session could mint a
    // replacement past it. prompt=none is how a silent renewal asks.
    [Fact]
    public async Task Revoking_a_subject_stops_its_session_from_minting_more()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var subject = SubjectOf(tokens);

        var codeBefore = await AuthorizeAndExtractCodeAsync(client, discovery, SilentRenewal());
        Assert.False(string.IsNullOrEmpty(codeBefore));

        await RevokerOf(host).RevokeSubjectAsync(
            TestTenant.Of(host.Services),
            subject, cancellationToken: TestContext.Current.CancellationToken);

        var error = await AuthorizeAndExtractErrorAsync(client, discovery, SilentRenewal());

        // OpenID Connect Core 1.0 Section 3.1.2.6: the server requires End-User authentication and cannot
        // complete the request without showing a user interface.
        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    [Fact]
    public async Task Revoking_a_session_stops_that_session_from_minting_more()
    {
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var sessionId = SessionOf(tokens);

        var codeBefore = await AuthorizeAndExtractCodeAsync(client, discovery, SilentRenewal());
        Assert.False(string.IsNullOrEmpty(codeBefore));

        await RevokerOf(host).RevokeSessionAsync(
            TestTenant.Of(host.Services),
            sessionId, cancellationToken: TestContext.Current.CancellationToken);

        var error = await AuthorizeAndExtractErrorAsync(client, discovery, SilentRenewal());

        Assert.Equal(ErrorCodes.LoginRequired, error);
    }

    // Control for Revoking_a_subject_stops_its_session_from_minting_more: a flag instead of a time comparison would
    // refuse every later sign-in for as long as the record is kept.
    [Fact]
    public async Task A_cutoff_older_than_the_sign_in_leaves_the_session_working()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var subject = SubjectOf(tokens);

        var anHourAgo = ClockOf(host).GetUtcNow().AddHours(-1);
        await RevokerOf(host).RevokeSubjectAsync(TestTenant.Of(host.Services), subject, anHourAgo, TestContext.Current.CancellationToken);

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, SilentRenewal());

        Assert.False(string.IsNullOrEmpty(code));
    }

    // The code predates the cutoff while the tokens it would mint are new, and rotation carries the first issue time
    // forward, so the refresh family would outlive the revocation.
    [Fact]
    public async Task A_code_authorized_before_the_revocation_cannot_be_redeemed()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var subject = SubjectOf(tokens);

        // The first code, redeemed before revocation, shows these are redeemable, so the later refusal is revocation's.
        var (firstVerifier, firstCode) = await TakeCodeAsync(client, discovery);
        var (secondVerifier, secondCode) = await TakeCodeAsync(client, discovery);

        var beforeRevocation = await RedeemAsync(client, discovery, firstCode, firstVerifier);
        Assert.True(
            beforeRevocation.IsSuccessStatusCode,
            $"the code should be redeemable before the revocation, got {(int)beforeRevocation.StatusCode}");

        await RevokerOf(host).RevokeSubjectAsync(
            TestTenant.Of(host.Services),
            subject, cancellationToken: TestContext.Current.CancellationToken);

        var afterRevocation = await RedeemAsync(client, discovery, secondCode, secondVerifier);

        await AssertInvalidGrantAsync(afterRevocation);
    }

    // A code approved before the withdrawal must not found a family that outlives it; one approved after is redeemed.
    [Fact]
    public async Task A_code_approved_before_a_revocation_at_its_client_cannot_be_redeemed_and_one_approved_after_can()
    {
        // No clock tolerance, so the code approved right after the revocation is past it at once.
        await using var host = CreateIsolatedHost(options => options.ReplicaClockSkew = TimeSpan.Zero);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var (verifierBefore, codeBefore) = await TakeCodeAsync(client, discovery);

        await RevokerOf(host).RevokeSubjectAtClientAsync(
            TestTenant.Of(host.Services),
            SubjectOf(tokens),
            TestConstants.ConfidentialClientId,
            cancellationToken: TestContext.Current.CancellationToken);

        await AssertInvalidGrantAsync(await RedeemAsync(client, discovery, codeBefore, verifierBefore));

        var (verifierAfter, codeAfter) = await TakeCodeAsync(client, discovery);
        var redeemedAfter = await RedeemAsync(client, discovery, codeAfter, verifierAfter);
        Assert.True(
            redeemedAfter.IsSuccessStatusCode,
            $"a code approved after the revocation should be redeemed, got {(int)redeemedAfter.StatusCode}");
    }

    // An ID token names its client only as its audience, so a check reading client_id alone would let it through.
    [Fact]
    public async Task An_id_token_issued_before_a_revocation_at_its_client_cannot_be_exchanged()
    {
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

        var beforeRevocation = await ExchangeIdTokenAsync(client, discovery, idToken);
        Assert.True(
            beforeRevocation.IsSuccessStatusCode,
            $"the ID token should be exchanged before the revocation, got {(int)beforeRevocation.StatusCode}");

        await RevokerOf(host).RevokeSubjectAtClientAsync(
            TestTenant.Of(host.Services),
            SubjectOf(tokens),
            TestConstants.ConfidentialClientId,
            cancellationToken: TestContext.Current.CancellationToken);

        var afterRevocation = await ExchangeIdTokenAsync(client, discovery, idToken);
        Assert.Equal(HttpStatusCode.BadRequest, afterRevocation.StatusCode);
    }

    [Fact]
    public async Task An_id_token_of_a_revoked_session_cannot_be_exchanged()
    {
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

        var beforeRevocation = await ExchangeIdTokenAsync(client, discovery, idToken);
        Assert.True(
            beforeRevocation.IsSuccessStatusCode,
            $"the ID token should be exchanged before the revocation, got {(int)beforeRevocation.StatusCode}");

        await RevokerOf(host).RevokeSessionAsync(
            TestTenant.Of(host.Services),
            SessionOf(tokens), cancellationToken: TestContext.Current.CancellationToken);

        var afterRevocation = await ExchangeIdTokenAsync(client, discovery, idToken);
        Assert.Equal(HttpStatusCode.BadRequest, afterRevocation.StatusCode);
    }

    // It names no session, so revoking its session could not refuse it, hence it is not accepted for exchange at all.
    [Fact]
    public async Task An_id_token_naming_no_session_cannot_be_exchanged()
    {
        await using var host = CreateIsolatedHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var idToken = tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>();

        var response = await ExchangeIdTokenAsync(client, discovery, idToken);

        var body = await ReadJsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // Asked at introspection, on both sides of the revocation on one host: "inactive after" alone is also what a host
    // answering inactive for everything would give.
    [Theory]
    [InlineData(TokenExchangeTokenTypes.AccessToken, 1)]
    [InlineData(TokenExchangeTokenTypes.IdToken, 1)]
    [InlineData(TokenExchangeTokenTypes.RefreshToken, 1)]
    [InlineData(TokenExchangeTokenTypes.AccessToken, 2)]
    [InlineData(TokenExchangeTokenTypes.IdToken, 2)]
    [InlineData(TokenExchangeTokenTypes.RefreshToken, 2)]
    public async Task A_token_exchanged_from_a_revoked_session_is_refused(string subjectTokenType, int exchanges)
    {
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var sessionId = SessionOf(tokens);

        var token = tokens[ResponseMemberOf(subjectTokenType)]!.GetValue<string>();
        var tokenType = subjectTokenType;
        for (var i = 0; i < exchanges; i++)
        {
            var exchanged = await ExchangeAsConfidentialClientAsync(client, discovery, token, tokenType);
            token = exchanged[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
            tokenType = TokenExchangeTokenTypes.AccessToken;
        }

        var beforeRevocation = await IntrospectAsync(client, discovery, token, TestConstants.ConfidentialClientId);
        Assert.True(
            beforeRevocation[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>(),
            "the exchanged token should be active before the revocation");

        await RevokerOf(host).RevokeSessionAsync(
            TestTenant.Of(host.Services),
            sessionId, cancellationToken: TestContext.Current.CancellationToken);

        var afterRevocation = await IntrospectAsync(client, discovery, token, TestConstants.ConfidentialClientId);
        Assert.False(
            afterRevocation[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>(),
            "the exchanged token should be inactive once its subject token's session is revoked");
    }

    // The cutoff falls between the sign-in and the refresh token's issue, so only the session's authentication time,
    // not the token's issue time, is before it.
    [Fact]
    public async Task A_refresh_token_of_a_revoked_session_is_refused_for_exchange_as_at_the_refresh_grant()
    {
        // No clock tolerance, so a cutoff a second after the sign-in is after it at once
        await using var host = Factory.WithSessionLogout(options => options.ReplicaClockSkew = TimeSpan.Zero);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var first = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var signedInAt = DateTimeOffset.FromUnixTimeSeconds(
            DecodeJwtPayload(first[TokenResponse.Parameters.IdToken]!.GetValue<string>())[IanaClaimTypes.AuthTime]!
                .GetValue<long>());

        // A second family from the same session, begun well after the sign-in
        await Task.Delay(TimeSpan.FromSeconds(2.5), TestContext.Current.CancellationToken);
        var second = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = second[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

        var beforeRevocation = await ExchangeRefreshTokenAsync(client, discovery, refreshToken);
        Assert.True(
            beforeRevocation.IsSuccessStatusCode,
            $"the refresh token should be exchanged before the revocation, got {(int)beforeRevocation.StatusCode}");

        await RevokerOf(host).RevokeSessionAsync(
            TestTenant.Of(host.Services),
            SessionOf(first),
            signedInAt.AddSeconds(1),
            TestContext.Current.CancellationToken);

        await AssertInvalidGrantAsync(await RefreshAsync(client, discovery, refreshToken));

        var afterRevocation = await ExchangeRefreshTokenAsync(client, discovery, refreshToken);
        var body = await ReadJsonAsync(afterRevocation);
        Assert.Equal(HttpStatusCode.BadRequest, afterRevocation.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    private static Task<HttpResponseMessage> ExchangeRefreshTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken)
        => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = refreshToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.RefreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static Task<HttpResponseMessage> ExchangeIdTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string idToken)
        => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = idToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.IdToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static async Task<(string Verifier, string Code)> TakeCodeAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var (verifier, challenge) = GeneratePkcePair();

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}",
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        return (verifier, code);
    }

    private static async Task<HttpResponseMessage> RedeemAsync(
        HttpClient client, DiscoveryDocument discovery, string code, string verifier) =>
        await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    // The code challenge matters: without it the PKCE client gets invalid_request before any session is looked at.
    private static Dictionary<string, string> SilentRenewal()
    {
        var (_, challenge) = GeneratePkcePair();

        return new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.Prompt] = Prompts.None,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
    }

    private static string SessionOf(JsonObject tokens)
    {
        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>());
        return payload[IanaClaimTypes.Sid]!.GetValue<string>();
    }

    private WebApplicationFactory<Program> CreateIsolatedHost()
        => Factory.WithWebHostBuilder(_ => { });

    private WebApplicationFactory<Program> CreateIsolatedHost(Action<OidcOptions> configure)
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.Configure(configure)));

    private static async Task EndSessionAsync(
        HttpClient client, DiscoveryDocument discovery, string idToken)
    {
        var endpoint = discovery.EndSessionEndpoint;
        Assert.NotNull(endpoint);

        var response = await client.GetAsync(
            $"{endpoint}?{EndSessionRequest.Parameters.IdTokenHint}={Uri.EscapeDataString(idToken)}",
            TestContext.Current.CancellationToken);

        Assert.True(
            response.IsSuccessStatusCode || response.StatusCode is HttpStatusCode.Found,
            $"the logout should be accepted, got {(int)response.StatusCode}");
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static ITokenRevoker RevokerOf(WebApplicationFactory<Program> host)
        => host.Services.GetRequiredService<ITokenRevoker>();

    private static TimeProvider ClockOf(WebApplicationFactory<Program> host)
        => host.Services.GetRequiredService<TimeProvider>();

    private static string SubjectOf(JsonObject tokens)
    {
        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>());
        return payload[IanaClaimTypes.Sub]!.GetValue<string>();
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static async Task AssertInvalidGrantAsync(HttpResponseMessage response)
    {
        var body = await ReadJsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }
}
