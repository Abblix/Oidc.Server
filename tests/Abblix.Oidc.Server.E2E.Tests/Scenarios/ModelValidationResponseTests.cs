// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class ModelValidationResponseTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task Authorize_WithInvalidPromptValue_ReturnsOAuthInvalidRequestJson()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var (_, challenge) = GeneratePkcePair();
        var authorizeUri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,

            // Outside the spec's prompt values, so model validation rejects it before redirect_uri is checked:
            // the answer is a direct response, not a redirect with an error.
            [AuthorizationRequest.Parameters.Prompt] = "bogus",
        });

        var response = await client.GetAsync(authorizeUri, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // The decisive check: OAuth JSON, not the [ApiController] default ValidationProblemDetails, whose
        // media type is application/problem+json and whose body carries no OAuth error code.
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var body = JsonNode.Parse(raw)!.AsObject();
        Assert.Equal(ErrorCodes.InvalidRequest, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
        Assert.False(string.IsNullOrWhiteSpace(body[ErrorResponse.Parameters.ErrorDescription]?.GetValue<string>()));
    }
}
