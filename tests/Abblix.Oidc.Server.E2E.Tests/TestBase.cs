// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests;

public abstract class TestBase(TestFactory factory)
{
    protected static async Task AssertInvalidRequestAsync(HttpClient client, Uri uri)
    {
        using var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {raw}");
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    protected static async Task AssertAnsweredAsWithoutAsync(
        Func<IEnumerable<KeyValuePair<string, string>>, Task<HttpResponseMessage>> send,
        Dictionary<string, string> parameters,
        string field,
        HttpStatusCode expected)
    {
        var (plainStatus, plainError, plainBody) = await AnswerOfAsync(send(parameters));
        Assert.True(plainStatus == expected, $"without {field}: {(int)plainStatus} {plainBody}");

        var (status, error, body) = await AnswerOfAsync(
            send(new Dictionary<string, string>(parameters) { [field] = "1" }));
        Assert.True(status == expected, $"with {field}: {(int)status} {body}");
        Assert.Equal(plainError, error);
    }

    private static async Task<(HttpStatusCode Status, string? Error, string Body)> AnswerOfAsync(
        Task<HttpResponseMessage> sending)
    {
        using var response = await sending;
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var error = response.Content.Headers.ContentType?.MediaType switch
        {
            System.Net.Mime.MediaTypeNames.Application.Json
                => JsonNode.Parse(body)?[ErrorResponse.Parameters.Error]?.GetValue<string>(),

            // A redirect or an empty answer carries no body to name an error in
            null => null,

            var other => throw new InvalidOperationException($"No error is read from an answer of type {other}."),
        };
        return (response.StatusCode, error, body);
    }

    protected TestFactory Factory => factory;

    protected HttpClient CreateClient()
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        return client;
    }

    protected static async Task<DiscoveryDocument> FetchDiscoveryAsync(HttpClient client)
    {
        var response = await client.GetAsync("/.well-known/openid-configuration");
        response.EnsureSuccessStatusCode();
        var doc = await response.Content.ReadFromJsonAsync<DiscoveryDocument>();
        Assert.NotNull(doc);
        return doc;
    }

    protected static async Task<JsonObject> RegisterClientAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        JsonObject body)
    {
        Assert.NotNull(discovery.RegistrationEndpoint);
        var response = await client.PostAsJsonAsync(discovery.RegistrationEndpoint, body);
        var raw = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, $"DCR failed: {(int)response.StatusCode} {raw}");
        var parsed = JsonNode.Parse(raw)?.AsObject();
        Assert.NotNull(parsed);
        return parsed;
    }

    protected static async Task<JsonObject> PushAuthorizationRequestAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        IEnumerable<KeyValuePair<string, string>> form)
    {
        Assert.NotNull(discovery.PushedAuthorizationRequestEndpoint);
        var response = await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint, form);
        var raw = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, $"PAR failed: {(int)response.StatusCode} {raw}");
        var parsed = JsonNode.Parse(raw)?.AsObject();
        Assert.NotNull(parsed);
        return parsed;
    }

    protected static Dictionary<string, string> CodeFlowParameters(string clientId, string codeChallenge) => new()
    {
        [AuthorizationRequest.Parameters.ClientId] = clientId,
        [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
        [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
        [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
        [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
        [AuthorizationRequest.Parameters.CodeChallenge] = codeChallenge,
        [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
    };

    protected static async Task<string> AuthorizeAndExtractCodeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        Dictionary<string, string> queryParams) =>
        await AuthorizeAndExtractFromCallbackAsync(
            client, discovery, queryParams, ResponseParameters.Code);

    protected static async Task<string> AuthorizeAndExtractErrorAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        Dictionary<string, string> queryParams) =>
        await AuthorizeAndExtractFromCallbackAsync(client, discovery, queryParams, ResponseParameters.Error);

    protected static async Task<string> AuthorizeAndExtractResponseJwtAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        Dictionary<string, string> queryParams) =>
        await AuthorizeAndExtractFromCallbackAsync(client, discovery, queryParams, ResponseParameters.Response);

    protected static async Task<string> AuthorizeAndExtractFromCallbackAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        IEnumerable<KeyValuePair<string, string>> queryParams,
        string paramName)
    {
        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, queryParams);
        var response = await client.GetAsync(uri);
        Assert.True(
            response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"/authorize returned {(int)response.StatusCode}, expected redirect. Body: {await response.Content.ReadAsStringAsync()}");
        var location = response.Headers.Location ?? throw new InvalidOperationException("/authorize did not set Location header");
        var query = System.Web.HttpUtility.ParseQueryString(location.Query);
        return query[paramName] ?? throw new InvalidOperationException($"No '{paramName}' in callback URI: {location}");
    }

    protected static async Task<JsonObject> ExchangeCodeForTokensAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        IEnumerable<KeyValuePair<string, string>> form)
    {
        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form);
        var raw = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, $"/token failed: {(int)response.StatusCode} {raw}");
        var parsed = JsonNode.Parse(raw)?.AsObject();
        Assert.NotNull(parsed);
        return parsed;
    }

    // An endpoint a client authenticates at, named as the discovery document names it, and a request it takes, before
    // the client's credentials are added.
    protected static (Uri Endpoint, Dictionary<string, string> Form) RequestTo(
        string endpointName, DiscoveryDocument discovery, string clientId) => endpointName switch
    {
        nameof(DiscoveryDocument.TokenEndpoint) => (discovery.TokenEndpoint,
            new() { [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials }),
        nameof(DiscoveryDocument.IntrospectionEndpoint) => (discovery.IntrospectionEndpoint!,
            new() { [IntrospectionRequest.Parameters.Token] = "any-token" }),
        nameof(DiscoveryDocument.RevocationEndpoint) => (discovery.RevocationEndpoint!,
            new() { [RevocationRequest.Parameters.Token] = "any-token" }),
        nameof(DiscoveryDocument.PushedAuthorizationRequestEndpoint) => (discovery.PushedAuthorizationRequestEndpoint!,
            CodeFlowParameters(clientId, GeneratePkcePair().Challenge)),
        nameof(DiscoveryDocument.DeviceAuthorizationEndpoint) => (discovery.DeviceAuthorizationEndpoint!,
            new() { [DeviceAuthorizationRequest.Parameters.Scope] = Scopes.OpenId }),
        nameof(DiscoveryDocument.BackChannelAuthenticationEndpoint) => (discovery.BackChannelAuthenticationEndpoint!,
            new()
            {
                [BackChannelAuthenticationRequest.Parameters.Scope] = Scopes.OpenId,
                [BackChannelAuthenticationRequest.Parameters.LoginHint] = ReachableUserDeviceHandler.Subject,
            }),
        _ => throw new ArgumentOutOfRangeException(nameof(endpointName), endpointName, null),
    };

    protected static Dictionary<string, string> CodeExchangeForm(
        string clientId, string clientSecret, string code, string verifier) => new()
    {
        [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
        [TokenRequest.Parameters.Code] = code,
        [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        [TokenRequest.Parameters.CodeVerifier] = verifier,
        [ClientRequest.Parameters.ClientId] = clientId,
        [ClientRequest.Parameters.ClientSecret] = clientSecret,
    };

    private static async Task<JsonObject> ObtainTokensAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, string clientSecret, string scope)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(clientId, challenge);
        parameters[AuthorizationRequest.Parameters.Scope] = scope;

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);
        return await ExchangeCodeForTokensAsync(
            client, discovery, CodeExchangeForm(clientId, clientSecret, code, verifier));
    }

    protected static async Task<string> ObtainAccessTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, string clientSecret)
    {
        var tokens = await ObtainTokensAsync(client, discovery, clientId, clientSecret, Scopes.OpenId);
        return tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
    }

    protected static async Task<HttpResponseMessage> RefreshAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken) =>
        await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    protected static async Task<HttpResponseMessage> RevokeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string token,
        string clientId = TestConstants.ConfidentialClientId) =>
        await FormPostHelpers.PostFormAsync(client, discovery.RevocationEndpoint!, new Dictionary<string, string>
        {
            [RevocationRequest.Parameters.Token] = token,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    protected static Task<JsonObject> ObtainConfidentialOfflineTokensAsync(
        HttpClient client, DiscoveryDocument discovery)
        => ObtainTokensAsync(
            client,
            discovery,
            TestConstants.ConfidentialClientId,
            TestConstants.ConfidentialClientSecret,
            $"{Scopes.OpenId} {Scopes.OfflineAccess}");

    // RFC 7519 section 4.1.3: aud is in general an array, and a single audience MAY be carried as a string.
    protected static string[] ExtractAudiences(JsonObject payload) =>
        payload[JwtClaimTypes.Audience] switch
        {
            JsonArray array => array.Select(node => node!.GetValue<string>()).ToArray(),
            JsonValue value => [value.GetValue<string>()],
            _ => [],
        };

    protected static async Task<JsonObject> ObtainResourceGrantTokensAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, challenge);
        parameters[AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}";
        parameters[AuthorizationRequest.Parameters.Resource] = TestConstants.ApiResource;
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        return await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
    }

    protected static string ResponseMemberOf(string tokenType) => tokenType switch
    {
        TokenExchangeTokenTypes.AccessToken => TokenResponse.Parameters.AccessToken,
        TokenExchangeTokenTypes.IdToken => TokenResponse.Parameters.IdToken,
        TokenExchangeTokenTypes.RefreshToken => TokenResponse.Parameters.RefreshToken,
        _ => throw new ArgumentOutOfRangeException(nameof(tokenType), tokenType, null),
    };

    protected static Task<JsonObject> ExchangeAsConfidentialClientAsync(
        HttpClient client, DiscoveryDocument discovery, string subjectToken, string subjectTokenType)
        => ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = subjectTokenType,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    protected static KeyValuePair<string, string>[] ScopeNaming(string[] scope, bool namesResource) =>
    [
        new(TokenRequest.Parameters.Scope, string.Join(' ', scope)),
        .. namesResource
            ? [new KeyValuePair<string, string>(TokenRequest.Parameters.Resource, TestConstants.ApiResource)]
            : Array.Empty<KeyValuePair<string, string>>(),
    ];

    protected static async Task<JsonObject> AssertAnsweredAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var body = JsonNode.Parse(raw)!.AsObject();
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"expected 200, got {(int)response.StatusCode}: {body}");
        return body;
    }

    protected static void AssertIssuedScope(string[] expected, JsonObject tokens)
    {
        var stated = tokens[TokenResponse.Parameters.Scope]?.GetValue<string>().Split(' ') ?? [];
        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        var carried = payload[IanaClaimTypes.Scope]?.GetValue<string>().Split(' ') ?? [];

        Assert.Equal(expected.Order(StringComparer.Ordinal), stated.Order(StringComparer.Ordinal));
        Assert.Equal(expected.Order(StringComparer.Ordinal), carried.Order(StringComparer.Ordinal));
    }

    protected static JsonObject DecodeJwtPayload(string jwt)
    {
        var parts = jwt.Split('.');
        Assert.True(parts.Length == 3, "JWT must have 3 segments");

        var payload = Base64UrlDecode(parts[1]);
        var parsed = JsonNode.Parse(payload)?.AsObject();
        Assert.NotNull(parsed);

        return parsed;
    }

    // Every confidential test client carries the same secret, so only the caller's identity varies.
    protected static async Task<JsonObject> IntrospectAsync(
        HttpClient client, DiscoveryDocument discovery, string token, string callerClientId)
    {
        Assert.NotNull(discovery.IntrospectionEndpoint);
        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.IntrospectionEndpoint);
        request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = callerClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [IntrospectionRequest.Parameters.Token] = token,
            [IntrospectionRequest.Parameters.TokenTypeHint] = UserInfoRequest.Parameters.AccessToken,
        });

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"introspect failed: {(int)response.StatusCode} {raw}");

        var body = JsonNode.Parse(raw)?.AsObject();
        Assert.NotNull(body);
        return body;
    }

    protected async Task<JsonObject> PerformParFlowAsync(
        string clientId,
        string clientSecret,
        string redirectUri,
        string authorizationDetailsWireJson,
        string scope = Scopes.OpenId,
        HttpClient? client = null)
    {
        client ??= CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();

        var parResponse = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = redirectUri,
            [AuthorizationRequest.Parameters.Scope] = scope,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            [AuthorizationRequest.Parameters.AuthorizationDetails] = authorizationDetailsWireJson,
        });
        var requestUri = parResponse[PushedAuthorizationResponse.Parameters.RequestUri]?.GetValue<string>()
            ?? throw new InvalidOperationException("PAR did not return request_uri");

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.RequestUri] = requestUri,
        });

        return await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = redirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
        });
    }

    private async Task<HttpResponseMessage> PushAuthorizationRequestRawAsync(
        IEnumerable<KeyValuePair<string, string>> form)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        return await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, form);
    }

    protected async Task AssertParRejectedWithInvalidAuthorizationDetailsAsync(
        string clientId,
        string authorizationDetailsWireJson)
    {
        var (_, challenge) = GeneratePkcePair();
        var response = await PushAuthorizationRequestRawAsync(new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            [AuthorizationRequest.Parameters.AuthorizationDetails] = authorizationDetailsWireJson,
        });

        var raw = await response.Content.ReadAsStringAsync();
        Assert.False(response.IsSuccessStatusCode,
            $"Expected error response but got {(int)response.StatusCode}: {raw}");
        var body = JsonNode.Parse(raw)?.AsObject();
        var errorCode = body?[ErrorResponse.Parameters.Error]?.GetValue<string>();
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, errorCode);
    }

    internal static (string Verifier, string Challenge) GeneratePkcePair()
    {
        var verifierBytes = RandomNumberGenerator.GetBytes(32);
        var verifier = Base64UrlEncode(verifierBytes);
        var challengeBytes = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var challenge = Base64UrlEncode(challengeBytes);
        return (verifier, challenge);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    protected static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
