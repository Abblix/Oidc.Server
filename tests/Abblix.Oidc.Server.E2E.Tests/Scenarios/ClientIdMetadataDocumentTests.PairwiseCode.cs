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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class ClientIdMetadataDocumentTests
{
    private const string DeliveredTo = "https://own.example.org/cb";

    // A code goes to the redirect URI the client had when it was issued, and the identifier it names is sealed
    // for the sector the client has when the code is redeemed, so the code is redeemed only when it was delivered to a
    // redirect URI of the document served at that moment
    [Fact]
    public async Task ACodeDeliveredOutsideTheSectorOfTheDocumentNowServed_IsNotRedeemed()
    {
        Serve(PairwiseCodeDocument(DeliveredTo), "no-store");
        await using var host = CreateHost(configureServices: services => services
            .PostConfigure<TestTenantSettings>(tenant =>
                tenant.PairwiseSubject = new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) }));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(ClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = DeliveredTo;
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        Serve(PairwiseCodeDocument(TestConstants.RedirectUri), "no-store");
        var form = CodeExchange(code, verifier);
        form[TokenRequest.Parameters.RedirectUri] = DeliveredTo;
        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // Control: the document the code was issued under, served again, redeems it, and the identifier is the sector's
    [Fact]
    public async Task ACodeDeliveredWithinTheSectorOfTheDocumentNowServed_IsRedeemed()
    {
        Serve(PairwiseCodeDocument(DeliveredTo), "no-store");
        await using var host = CreateHost(configureServices: services => services
            .PostConfigure<TestTenantSettings>(tenant =>
                tenant.PairwiseSubject = new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) }));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(ClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = DeliveredTo;
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        var form = CodeExchange(code, verifier);
        form[TokenRequest.Parameters.RedirectUri] = DeliveredTo;
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, form);

        Assert.False(string.IsNullOrEmpty(DecodeJwtPayload(tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>())[JwtClaimTypes.Subject]?.GetValue<string>()));
    }

    private static JsonObject PairwiseCodeDocument(string redirectUri)
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.SubjectType] = SubjectTypes.Pairwise;
        document[RegistrationMembers.RedirectUris] = new JsonArray(redirectUri);
        return document;
    }

    private void Serve(JsonObject document, string cacheControl) => _origin.Serve(ClientId, document.ToJsonString(), cacheControl);
}
