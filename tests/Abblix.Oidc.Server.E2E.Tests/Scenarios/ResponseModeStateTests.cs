// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Web;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 4.1.2 has the state come back as "the exact value received from the client", in whichever way the
// client asks to be answered.
public class ResponseModeStateTests(TestFactory factory) : TestBase(factory)
{
    // The parameter the JWT response modes answer with (JARM section 2.3)
    private const string Response = "response";

    public static readonly MatrixTheoryData<string, string> Rows = new(
        [
            ResponseModes.Query, ResponseModes.Fragment, ResponseModes.FormPost,
            ResponseModes.Jwt, ResponseModes.QueryJwt, ResponseModes.FragmentJwt, ResponseModes.FormPostJwt,
        ],
        ["a\u0001b", "a\u000bb", "a\uffffb", "a\ud83d\ude00b", "\"><b x='1'>&lt;&\u0001"]);

    [Theory]
    [MemberData(nameof(Rows))]
    public async Task AState_ComesBackUnchanged(string responseMode, string state)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
                [AuthorizationRequest.Parameters.ResponseMode] = responseMode,
                [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
                [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
                [AuthorizationRequest.Parameters.State] = state,
                [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
                [AuthorizationRequest.Parameters.CodeChallenge] = GeneratePkcePair().Challenge,
                [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            }),
            TestContext.Current.CancellationToken);

        var answer = await AnswerInAsync(response);
        if (answer(Response) is { } token)
        {
            var claims = JsonNode.Parse(Base64Url.DecodeFromChars(token.Split('.')[1]))!;
            answer = name => claims[name]?.GetValue<string>();
        }

        Assert.NotNull(answer(ResponseParameters.Code));
        Assert.Equal(state, answer(ResponseParameters.State));
    }

    private static async Task<Func<string, string?>> AnswerInAsync(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.OK)
        {
            // As HTML has a browser read it: a quoted attribute ends at the next quote, and a character reference
            // stands for its character
            var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            return name => Regex.Match(page, $"name=\"{name}\" value=\"([^\"]*)\"", RegexOptions.None, TimeSpan.FromSeconds(1))
                is { Success: true } input
                ? HttpUtility.HtmlDecode(input.Groups[1].Value)
                : null;
        }

        var location = response.Headers.NonValidated["Location"].ToString();
        var parameters = HttpUtility.ParseQueryString(location[(location.IndexOfAny(['?', '#']) + 1)..], Encoding.UTF8);
        return name => parameters[name];
    }
}
