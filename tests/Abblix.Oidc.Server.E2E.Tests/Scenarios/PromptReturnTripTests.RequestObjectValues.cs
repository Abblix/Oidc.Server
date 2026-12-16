// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class PromptReturnTripTests
{
    public enum RequestObjectPassing
    {
        ByValue,
        ByReference,
        Pushed,
    }

    public static TheoryData<string, string, RequestObjectPassing> UnsupportedValuesByPassing()
    {
        (string Name, string Value)[] unsupported =
        [
            (AuthorizationRequest.Parameters.ResponseMode, "bogus"),
            (AuthorizationRequest.Parameters.Display, "hologram"),
            (AuthorizationRequest.Parameters.CodeChallengeMethod, "S1"),
        ];

        var data = new TheoryData<string, string, RequestObjectPassing>();
        foreach (var (name, value) in unsupported)
        {
            foreach (var passing in Enum.GetValues<RequestObjectPassing>())
                data.Add(name, value, passing);
        }

        return data;
    }

    // An unsupported response mode leaves no way to deliver an error, hence a 400. A pushed object is answered by the
    // pushed endpoint itself (RFC 9126 section 2.3), so there only the error code has to match.
    [Theory]
    [MemberData(nameof(UnsupportedValuesByPassing))]
    public async Task UnsupportedValue_InRequestObject_IsAnsweredAsInTheQuery(
        string name,
        string value,
        RequestObjectPassing passing)
    {
        var served = new RequestObjectServer();
        var (client, host) = StartServing(served);
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var query = AuthorizeParameters(Prompts.Login);
        query[name] = value;
        using var viaQuery = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query), TestContext.Current.CancellationToken);
        var error = await ErrorOfAsync(viaQuery);
        Assert.Equal(ErrorCodes.InvalidRequest, error);

        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
            client,
            discovery,
            Prompts.Login,
            new Dictionary<string, string> { [name] = value },
            requestUris: [RequestObjectServer.Address]);

        using var viaObject = await SendRequestObjectAsync(
            client, discovery, clientId, clientSecret, requestObject, passing, served);

        if (passing != RequestObjectPassing.Pushed)
            Assert.Equal(viaQuery.StatusCode, viaObject.StatusCode);

        Assert.Equal(error, await ErrorOfAsync(viaObject));
    }

    // Described by the parameter's name in the characters RFC 6749 allows, never by the value the client wrote.
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.ResponseMode, "query\t")]
    [InlineData(AuthorizationRequest.Parameters.Prompt, "login\t")]
    public async Task UnsupportedValue_InRequestObject_IsDescribedByItsName(string name, string value)
    {
        var served = new RequestObjectServer();
        var (client, host) = StartServing(served);
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);

        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
            client,
            discovery,
            Prompts.Login,
            new Dictionary<string, string> { [name] = value },
            requestUris: [RequestObjectServer.Address]);

        using var response = await SendRequestObjectAsync(
            client, discovery, clientId, clientSecret, requestObject, RequestObjectPassing.ByValue, served);

        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorOfAsync(response));
        var description = await ParameterOfAsync(response, ResponseParameters.ErrorDescription);
        Assert.NotNull(description);
        Assert.All(description, character => Assert.True(
            RefusalDescriptionTests.IsAllowed(character), $"U+{(int)character:X4} in '{description}'"));
        Assert.Contains(name, description, StringComparison.Ordinal);
        Assert.DoesNotContain(RefusalDescriptionTests.AsEchoed(value), description, StringComparison.Ordinal);
    }

    private static readonly string[] BlankValues = [string.Empty, " ", "\t"];

    public static TheoryData<string> BlankResponseModes() => new(BlankValues);

    public static TheoryData<string, RequestObjectPassing> BlankResponseModesByPassing()
    {
        var data = new TheoryData<string, RequestObjectPassing>();
        foreach (var blank in BlankValues)
        {
            foreach (var passing in Enum.GetValues<RequestObjectPassing>())
                data.Add(blank, passing);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(BlankResponseModes))]
    public async Task BlankResponseMode_InTheQuery_IsTakenAsAbsent(string blank)
    {
        var (client, _, host) = Start();
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var query = AuthorizeParameters(Prompts.Login);
        query[AuthorizationRequest.Parameters.ResponseMode] = blank;

        var sentTo = await RedirectOf(client, QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query));

        Assert.Equal(LoginPath, PathOf(sentTo));
    }

    [Theory]
    [MemberData(nameof(BlankResponseModesByPassing))]
    public async Task BlankResponseMode_InRequestObject_IsTakenAsAbsent(string blank, RequestObjectPassing passing)
    {
        var served = new RequestObjectServer();
        var (client, host) = StartServing(served);
        using var _ = host;
        var discovery = await FetchDiscoveryAsync(client);
        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
            client,
            discovery,
            Prompts.Login,
            new Dictionary<string, string> { [AuthorizationRequest.Parameters.ResponseMode] = blank },
            requestUris: [RequestObjectServer.Address]);

        using var response = await SendRequestObjectAsync(
            client, discovery, clientId, clientSecret, requestObject, passing, served);

        if (passing == RequestObjectPassing.Pushed)
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        else
            Assert.Equal(LoginPath, PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task RequestObjectByReference_ReturnsFromTheLoginPage_WithACode()
    {
        var served = new RequestObjectServer();
        var endUser = new SignedInEndUser();
        var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(endUser));
            services.Replace(ServiceDescriptor.Singleton<ISecureHttpFetcher>(served));
        }));
        using var _ = host;
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var (clientId, clientSecret, requestObject) = await SignedRequestAsync(
            client, discovery, Prompts.Login, requestUris: [RequestObjectServer.Address]);

        using var response = await SendRequestObjectAsync(
            client, discovery, clientId, clientSecret, requestObject, RequestObjectPassing.ByReference, served);

        await WalkPagesAsync(
            client, discovery, clientId, response.Headers.Location!, false, (LoginPath, endUser.SignInAgain));
    }

    private static async Task<HttpResponseMessage> SendRequestObjectAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        string clientSecret,
        string requestObject,
        RequestObjectPassing passing,
        RequestObjectServer served)
    {
        switch (passing)
        {
            case RequestObjectPassing.ByValue:
                return await client.GetAsync(
                    await FirstLegAsync(client, discovery, clientId, clientSecret, requestObject, pushed: false),
                    TestContext.Current.CancellationToken);

            case RequestObjectPassing.ByReference:
            {
                served.Content = requestObject;
                var response = await client.GetAsync(
                    Authorize(discovery, clientId, RequestObjectServer.Address),
                    TestContext.Current.CancellationToken);
                Assert.Equal(new Uri(RequestObjectServer.Address), served.Fetched);
                return response;
            }

            case RequestObjectPassing.Pushed:
                return await FormPostHelpers.PostFormAsync(
                    client,
                    discovery.PushedAuthorizationRequestEndpoint!,
                    new Dictionary<string, string>
                    {
                        [AuthorizationRequest.Parameters.ClientId] = clientId,
                        [ClientRequest.Parameters.ClientSecret] = clientSecret,
                        [AuthorizationRequest.Parameters.Request] = requestObject,
                    });

            default:
                throw new ArgumentOutOfRangeException(nameof(passing), passing, null);
        }
    }

    private sealed class RequestObjectServer : ISecureHttpFetcher
    {
        public const string Address = "https://client.example.com/request.jwt";

        public string? Content { get; set; }

        public Uri? Fetched { get; private set; }

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri, bool refetch = false)
        {
            Fetched = uri;
            return Task.FromResult<Result<T, OidcError>>((T)(object)Content!);
        }
    }

    private (HttpClient Client, IDisposable Host) StartServing(RequestObjectServer served)
    {
        var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(new SignedInEndUser()));
            services.Replace(ServiceDescriptor.Singleton<ISecureHttpFetcher>(served));
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        return (client, host);
    }

    private static Task<string?> ErrorOfAsync(HttpResponseMessage response)
        => ParameterOfAsync(response, ResponseParameters.Error);

    private static async Task<string?> ParameterOfAsync(HttpResponseMessage response, string name)
    {
        if (response.Headers.Location is { } location)
            return QueryValue(location, name);

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        return body[name]?.GetValue<string>();
    }
}
