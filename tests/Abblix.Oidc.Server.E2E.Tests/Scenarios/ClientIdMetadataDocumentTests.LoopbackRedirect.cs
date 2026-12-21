// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Model;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class ClientIdMetadataDocumentTests
{
    // Section 4.2 and RFC 9700 section 4.1.3 let a loopback redirect URI vary its port, so a document
    // listing none, and naming no application type, is served on the port the app listens on.
    [Theory]
    [InlineData("http://localhost:53111/callback")]
    [InlineData("http://127.0.0.1:53111/callback")]
    public async Task ALoopbackRedirectUriOnAnotherPort_IsServedAndItsCodeRedeemed(string redirectUri)
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.RedirectUris] =
            new JsonArray("http://localhost/callback", "http://127.0.0.1/callback");
        Serve(document);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(ClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = redirectUri;

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);
        var exchange = CodeExchange(code, verifier);
        exchange[TokenRequest.Parameters.RedirectUri] = redirectUri;
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, exchange);

        Assert.NotNull(tokens[TokenResponse.Parameters.AccessToken]);
    }
}
