// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// What of the end user's sign-in session reaches the access tokens issued for it, at the code exchange and at a
/// refresh alike.
/// </summary>
public class SessionClaimsInTokensTests(TestFactory factory) : TestBase(factory)
{
    private static readonly AuthSession EndUser = new(
        Subject: "e2e-subject",
        SessionId: "e2e-session",
        AuthenticationTime: DateTimeOffset.UtcNow,
        IdentityProvider: "e2e-test");

    [Theory]
    [InlineData($"{Scopes.OpenId} {Scopes.OfflineAccess}", null)]
    [InlineData($"{Scopes.OpenId} {Scopes.Email} {Scopes.OfflineAccess}", "user@example.com")]
    public async Task An_access_token_carries_the_session_email_under_the_email_scope(string scope, string? email)
    {
        var (first, refreshed) = await IssueAccessTokensAsync(
            EndUser with { Email = "user@example.com", EmailVerified = true }, scope);

        Assert.All([first, refreshed], token =>
        {
            Assert.Equal(email, token[IanaClaimTypes.Email]?.GetValue<string>());
            Assert.Equal(email is not null, token.ContainsKey(IanaClaimTypes.EmailVerified));
        });
    }

    /// <summary>
    /// A host's additional claims reach the token under their own names, and leave its lifetime and the authority the
    /// grant gave as the server decided them.
    /// </summary>
    [Fact]
    public async Task Additional_session_claims_leave_the_tokens_own_claims_alone()
    {
        var (first, refreshed) = await IssueAccessTokensAsync(
            EndUser with
            {
                AdditionalClaims = new JsonObject
                {
                    ["tenant"] = "acme",
                    [JwtClaimTypes.ExpiresAt] = 4_102_444_800,
                    [IanaClaimTypes.AuthorizationDetails] = new JsonArray(new JsonObject { ["type"] = "payment" }),
                    [IanaClaimTypes.Act] = new JsonObject { [JwtClaimTypes.Subject] = "another" },
                },
            });

        Assert.All([first, refreshed], token =>
        {
            Assert.Equal("acme", token["tenant"]?.GetValue<string>());
            Assert.True(token[JwtClaimTypes.ExpiresAt]!.GetValue<long>()
                        <= token[JwtClaimTypes.IssuedAt]!.GetValue<long>() + TimeSpan.FromDays(1).TotalSeconds);
            Assert.False(token.ContainsKey(IanaClaimTypes.AuthorizationDetails));
            Assert.False(token.ContainsKey(IanaClaimTypes.Act));
        });
    }

    /// <summary>
    /// Signs <paramref name="session"/> in on a host of its own and returns the payloads of the access token issued
    /// for the code and of the one issued at the first refresh.
    /// </summary>
    private async Task<(JsonObject First, JsonObject Refreshed)> IssueAccessTokensAsync(
        AuthSession session, string scope = $"{Scopes.OpenId} {Scopes.OfflineAccess}")
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(new SignedInUser(session)))));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var issued = await ObtainConfidentialOfflineTokensAsync(client, discovery, scope);
        var refreshed = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = issued[TokenRequest.Parameters.RefreshToken]!.GetValue<string>(),
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        return (AccessTokenOf(issued), AccessTokenOf(refreshed));
    }

    private static JsonObject AccessTokenOf(JsonObject tokens)
        => DecodeJwtPayload(tokens[ResponseParameters.AccessToken]!.GetValue<string>());

    private sealed class SignedInUser(AuthSession session) : IAuthSessionService
    {
        public async IAsyncEnumerable<AuthSession> GetAvailableAuthSessions()
        {
            yield return session;
            await Task.CompletedTask;
        }

        public Task<AuthSession?> AuthenticateAsync() => Task.FromResult<AuthSession?>(session);

        public Task SignInAsync(AuthSession authSession) => Task.CompletedTask;

        public Task SignOutAsync() => Task.CompletedTask;
    }
}
