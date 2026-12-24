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
using System.Web;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Any text and any number a client may send ends in an answer, and one sent in a header is ASCII, the only text
// an HTTP server writes there.
public class RequestTextTests(TestFactory factory) : TestBase(factory)
{
    private const string LoneSurrogate = """{"userinfo":{"email":{"value":"\ud800"}}}""";

    [Theory]
    [InlineData(null)]
    [InlineData("""[{"type":5}]""")]
    public async Task AStateOutsideAscii_ComesBackPercentEncoded(string? authorizationDetails)
    {
        const string state = "\u00e9\u20ac";
        var parameters = Parameters();
        parameters[AuthorizationRequest.Parameters.State] = state;
        if (authorizationDetails is not null)
            parameters[AuthorizationRequest.Parameters.AuthorizationDetails] = authorizationDetails;

        using var response = await AuthorizeAsync(parameters);

        var answer = AnswerIn(response);
        Assert.Equal(state, answer[ResponseParameters.State]);
        Assert.Equal(
            authorizationDetails is null ? null : ErrorCodes.InvalidAuthorizationDetails,
            answer[ResponseParameters.Error]);
    }

    // The address goes out as RFC 3987 section 3.1 maps it to a URI: the host in Punycode where it has that
    // form, the rest percent-encoded.
    [Theory]
    [InlineData("https://b\u00fccher.example/\u00e9", "https://xn--bcher-kva.example/%C3%A9?")]
    [InlineData("https://\u0378.example/cb", "https://%CD%B8.example/cb?")]
    public async Task ARedirectUriOutsideAscii_IsSentInItsAsciiForm(string redirectUri, string expected)
    {
        var client = CreateClient();
        var registered = await RegisterClientAsync(client, await FetchDiscoveryAsync(client), new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { redirectUri },
        });
        var parameters = CodeFlowParameters(
            registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>(), GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = redirectUri;

        using var response = await AuthorizeAsync(parameters);

        AssertCodeIssued(response);
        Assert.StartsWith(expected, response.Headers.NonValidated["Location"].ToString());
    }

    // RFC 6749 section 4.1.2.1: error_description "MUST NOT include characters outside the set %x20-21 / %x23-5B /
    // %x5D-7E".
    [Theory]
    [InlineData("""[{"type":5}]""")]
    [InlineData("""[{"type":"\u00e9\u20ac"}]""")]
    public async Task ARefusedAuthorizationDetail_IsDescribedInCharactersTheRfcAllows(string authorizationDetails)
    {
        var parameters = Parameters();
        parameters[AuthorizationRequest.Parameters.AuthorizationDetails] = authorizationDetails;

        using var response = await AuthorizeAsync(parameters);

        var answer = AnswerIn(response);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, answer[ResponseParameters.Error]);
        var description = answer[ResponseParameters.ErrorDescription];
        Assert.NotNull(description);
        Assert.Matches(@"^[\x20-\x21\x23-\x5B\x5D-\x7E]+$", description);
    }

    // The in-memory server passes on what the Minimal API binding throws, so that host has its rows in BindingTests
#if !MINIMAL_API_TRANSPORT
    // RFC 8259 section 8.2: half of a surrogate pair is no Unicode character, so the value cannot be read.
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Claims, LoneSurrogate)]
    [InlineData(AuthorizationRequest.Parameters.Claims, """{"id_token":{"acr":{"values":["\ud800"]}}}""")]
    [InlineData(AuthorizationRequest.Parameters.AuthorizationDetails, """[{"type":"\ud800"}]""")]
    [InlineData(AuthorizationRequest.Parameters.AuthorizationDetails, """[{"type":"a","\ud800":1}]""")]
    public async Task AParameterHoldingHalfASurrogatePair_IsAnInvalidRequest(string parameter, string value)
    {
        var parameters = Parameters();
        parameters[parameter] = value;

        using var authorized = await AuthorizeAsync(parameters);

        Assert.Equal(HttpStatusCode.BadRequest, authorized.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorResponseReader.ErrorCodeOf(authorized));

        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        using var pushed = await client.PostAsync(
            discovery.PushedAuthorizationRequestEndpoint,
            new FormUrlEncodedContent(parameters),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, pushed.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorResponseReader.ErrorCodeOf(pushed));
    }
#endif

    // RFC 7519 section 7.2 step 10 has the claims set be completely valid JSON in UTF-8.
    [Theory]
    [InlineData("""{"iss":"\ud800"}""")]
    [InlineData("""{"state":"\ud800"}""")]
    [InlineData("""{"\ud800":1}""")]
    [InlineData($$"""{"claims":{{LoneSurrogate}}}""")]
    public async Task ARequestObjectHoldingHalfASurrogatePair_IsAnInvalidRequestObject(string members)
    {
        using var response = await AuthorizeByObjectAsync(members);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequestObject, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // OpenID Connect Core 1.0 section 3.1.2.1 has max_age limit the time elapsed since the login, so one reaching
    // further back than the calendar leaves every login recent enough.
    [Theory]
    [InlineData("100000000000")]
    [InlineData("922337203685")]
    public async Task AMaxAgeLongerThanTheCalendar_LimitsNothing(string maxAge)
    {
        var parameters = Parameters();
        parameters[AuthorizationRequest.Parameters.MaxAge] = maxAge;

        using var beside = await AuthorizeAsync(parameters);
        using var inside = await AuthorizeByObjectAsync($$"""{"max_age":{{maxAge}}}""");
        using var pushed = await AuthorizePushedAsync(parameters);

        AssertCodeIssued(beside);
        AssertCodeIssued(inside);
        AssertCodeIssued(pushed);
    }

    private static Dictionary<string, string> Parameters()
        => CodeFlowParameters(TestConstants.ConfidentialClientId, GeneratePkcePair().Challenge);

    private async Task<HttpResponseMessage> AuthorizeAsync(Dictionary<string, string> parameters)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        return await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);
    }

    private async Task<HttpResponseMessage> AuthorizePushedAsync(Dictionary<string, string> parameters)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        using var pushed = await FormPostHelpers.PostFormAsync(
            client, discovery.PushedAuthorizationRequestEndpoint!, new Dictionary<string, string>(parameters)
            {
                [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            });
        var answer = JsonNode.Parse(await pushed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.Created, pushed.StatusCode);

        return await AuthorizeAsync(new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.RequestUri] =
                answer[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
        });
    }

    // An Unsecured JWS (RFC 7515 appendix A.5) whose claims set is written as text, since the writer of a JSON object
    // refuses such a string itself
    private async Task<HttpResponseMessage> AuthorizeByObjectAsync(string members)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.RequestObjectSigningAlg] = SigningAlgorithms.None,
        });
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();

        var claims = new JsonObject();
        foreach (var (name, value) in CodeFlowParameters(clientId, GeneratePkcePair().Challenge))
        {
            if (!members.Contains($"\"{name}\"", StringComparison.Ordinal))
                claims[name] = value;
        }

        var payload = $"{claims.ToJsonString()[..^1]},{members[1..]}";
        var header = $$"""{"alg":"{{SigningAlgorithms.None}}"}""";

        return await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = clientId,
                [AuthorizationRequest.Parameters.Request] = string.Join(
                    '.',
                    Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header)),
                    Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payload)),
                    string.Empty),
            }),
            TestContext.Current.CancellationToken);
    }

    private static void AssertCodeIssued(HttpResponseMessage response)
    {
        var answer = AnswerIn(response);
        Assert.True(answer[ResponseParameters.Code] is not null, answer.ToString());
    }

    // The header is read as it was written, since the typed Location decodes and encodes again
    private static System.Collections.Specialized.NameValueCollection AnswerIn(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);
        var location = response.Headers.NonValidated["Location"].ToString();
        Assert.True(Ascii.IsValid(location), location);
        return HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..]);
    }
}
