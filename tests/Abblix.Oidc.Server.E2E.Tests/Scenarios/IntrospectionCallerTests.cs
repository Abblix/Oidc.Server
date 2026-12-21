// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 7662 section 4 requires a caller to be authenticated and only asks that it be "specifically
// authorized to call the introspection endpoint", saying nothing of whose token it asks about.
public class IntrospectionCallerTests(TestFactory factory) : TestBase(factory)
{
    // Without the authorization of section 4 a caller is told the token is inactive, the answer section 2.2
    // gives for a token it is not allowed to introspect.
    [Fact]
    public async Task An_authorized_caller_may_introspect_a_token_issued_to_another_client()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainConfidentialUserAccessTokenAsync(client, discovery);

        var body = await IntrospectAsync(client, discovery, accessToken, TestConstants.UnrestrictedClientId);

        Assert.True(
            body[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>(),
            $"an authorized protected resource was told a live token does not exist: {body.ToJsonString()}");
    }

    // RFC 7662 section 5: "measures MUST be taken to prevent disclosure of this information to unintended
    // parties", and section 2.2 lets the server answer different resources differently.
    [Fact]
    public async Task An_authorized_caller_does_not_receive_the_end_user_identifier()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainConfidentialUserAccessTokenAsync(client, discovery);

        var body = await IntrospectAsync(client, discovery, accessToken, TestConstants.UnrestrictedClientId);

        Assert.False(
            body.ContainsKey(IanaClaimTypes.Sub),
            $"the end-user identifier reached a caller the token was not issued to: {body.ToJsonString()}");
        Assert.True(body.ContainsKey(IanaClaimTypes.Exp), "the caller still needs the token's lifetime");
    }

    // The permission is all that differs here: without this case, an endpoint answering every
    // authenticated client would pass too.
    [Fact]
    public async Task A_caller_without_the_permission_may_not_introspect_another_clients_token()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainConfidentialUserAccessTokenAsync(client, discovery);

        var body = await IntrospectAsync(
            client, discovery, accessToken, TestConstants.ClientCredentialsClientId);

        Assert.False(
            body[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>(),
            $"a client with no introspection permission read another client's token: {body.ToJsonString()}");
    }

    // The subject is the asking client's own to begin with, so returning it discloses nothing.
    [Fact]
    public async Task The_tokens_own_client_still_receives_the_end_user_identifier()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainConfidentialUserAccessTokenAsync(client, discovery);

        var body = await IntrospectAsync(client, discovery, accessToken, TestConstants.ConfidentialClientId);

        Assert.True(body[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
        Assert.True(
            body.ContainsKey(IanaClaimTypes.Sub),
            $"the token's own client lost the subject it is entitled to: {body.ToJsonString()}");
    }

    private static async Task<string> ObtainConfidentialUserAccessTokenAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        return tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
    }

}
