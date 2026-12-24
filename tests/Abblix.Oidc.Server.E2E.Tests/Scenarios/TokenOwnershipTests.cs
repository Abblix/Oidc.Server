// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A registration access token belongs to the client whose registration it manages (RFC 7592 section 3).
/// </summary>
public class TokenOwnershipTests(TestFactory factory) : TestBase(factory)
{
    private const string OtherClientId = TestConstants.EmptyAllowlistClientId;

    [Fact]
    public async Task Another_client_introspecting_a_registration_access_token_finds_it_inactive()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, NewClientMetadata());
        var accessToken = registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>();

        var introspection = await IntrospectAsync(client, discovery, accessToken, OtherClientId);

        Assert.False(introspection["active"]!.GetValue<bool>());
    }

    private static JsonObject NewClientMetadata() => new()
    {
        [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
    };
}
