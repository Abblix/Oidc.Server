// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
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

/// <summary>
/// RFC 9700 section 4.11.2: "The authorization server MUST always authenticate the user first and, with the exception
/// of the silent authentication use case, prompt the user for credentials when needed, before redirecting the user."
/// </summary>
public class AuthorizationErrorsAfterLoginTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    private const string LoginPath = "/login";
    private const string UnknownScope = "unknown_scope";
    private static readonly Uri HostedRequestObject = new("https://rp.example.com/request.jwt");

    /// <summary>How the request reaches the authorization endpoint.</summary>
    public enum Transport
    {
        Query,
        RequestObject,
        HostedRequestObject,
    }

    [Theory]
    [InlineData(Transport.Query)]
    [InlineData(Transport.RequestObject)]
    [InlineData(Transport.HostedRequestObject)]
    public async Task An_error_reaches_the_client_once_the_end_user_has_logged_in(Transport transport)
    {
        await using var server = new Server(Factory);
        var discovery = await FetchDiscoveryAsync(server.Client);
        var parameters = ErroneousParameters();

        var login = await RedirectOfAsync(
            server.Client, discovery, await SendAsync(server, discovery, transport, parameters));

        AssertErrorAtTheClient(await LogInAndReturnAsync(server, discovery, login), parameters);
    }

    /// <summary>
    /// A request object is judged when the request arrives, not again when the login page sends the request back.
    /// </summary>
    [Fact]
    public async Task An_error_reaches_the_client_after_a_login_outlasting_the_request_object()
    {
        await using var server = new Server(Factory);
        var discovery = await FetchDiscoveryAsync(server.Client);
        var parameters = ErroneousParameters();

        var login = await RedirectOfAsync(
            server.Client, discovery, await SendAsync(server, discovery, Transport.RequestObject, parameters));
        server.Clock.Advance(RequestObjectLifetime + TimeSpan.FromMinutes(6));

        AssertErrorAtTheClient(await LogInAndReturnAsync(server, discovery, login), parameters);
    }

    /// <summary>
    /// The value a check refuses comes back from storage as it was sent, so the same check refuses it again.
    /// </summary>
    [Theory]
    [InlineData(AuthorizationRequest.Parameters.Resource, "orders-api", ErrorCodes.InvalidTarget)]
    [InlineData(
        AuthorizationRequest.Parameters.Claims, """{"id_token":{"sub":{"values":["alice",null]}}}""",
        ErrorCodes.InvalidRequest)]
    public async Task A_refused_value_is_refused_the_same_way_once_the_end_user_has_logged_in(
        string name, string value, string error)
    {
        await using var server = new Server(Factory);
        var discovery = await FetchDiscoveryAsync(server.Client);
        var parameters = CodeRequestParameters();
        parameters[name] = value;

        var login = await RedirectOfAsync(
            server.Client, discovery, await SendAsync(server, discovery, Transport.Query, parameters));

        AssertErrorAtTheClient(
            await LogInAndReturnAsync(server, discovery, login), parameters, error);
    }

    [Theory]
    [InlineData(Transport.Query)]
    [InlineData(Transport.RequestObject)]
    public async Task A_silent_requests_error_reaches_the_client_at_once(Transport transport)
    {
        await using var server = new Server(Factory);
        var discovery = await FetchDiscoveryAsync(server.Client);
        var parameters = ErroneousParameters();
        parameters[AuthorizationRequest.Parameters.Prompt] = Prompts.None;

        var answer = await RedirectOfAsync(
            server.Client, discovery, await SendAsync(server, discovery, transport, parameters));

        AssertErrorAtTheClient(answer, parameters);
    }

    [Fact]
    public async Task A_signed_in_end_users_error_reaches_the_client_at_once()
    {
        await using var server = new Server(Factory);
        server.EndUser.SignedInAs("alice");
        var discovery = await FetchDiscoveryAsync(server.Client);
        var parameters = ErroneousParameters();

        var answer = await RedirectOfAsync(
            server.Client, discovery, await SendAsync(server, discovery, Transport.Query, parameters));

        AssertErrorAtTheClient(answer, parameters);
    }

    private static Dictionary<string, string> ErroneousParameters()
        => new(CodeRequestParameters()) { [AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {UnknownScope}" };

    /// <summary>Signs the end user in at the login page, which sends the stored request back.</summary>
    private static Task<Uri> LogInAndReturnAsync(Server server, DiscoveryDocument discovery, Uri login)
    {
        Assert.True(login.AbsolutePath == LoginPath, $"sent to {login}");

        server.EndUser.SignedInAs("alice");
        var stored = System.Web.HttpUtility.ParseQueryString(login.Query)[AuthorizationRequest.Parameters.RequestUri]!;
        return RedirectOfAsync(server.Client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.RequestUri] = stored,
        });
    }

    private static void AssertErrorAtTheClient(
        Uri answer, Dictionary<string, string> parameters, string error = ErrorCodes.InvalidScope)
    {
        Assert.StartsWith(TestConstants.RedirectUri, answer.OriginalString);
        var query = System.Web.HttpUtility.ParseQueryString(answer.Query);
        Assert.Equal(error, query[ResponseParameters.Error]);
        Assert.Equal(parameters[AuthorizationRequest.Parameters.State], query[ResponseParameters.State]);
    }

    /// <summary>The query the client sends the browser with, the request itself travelling as asked.</summary>
    private static async Task<Dictionary<string, string>> SendAsync(
        Server server, DiscoveryDocument discovery, Transport transport, Dictionary<string, string> parameters)
    {
        if (transport == Transport.Query)
        {
            return new Dictionary<string, string>(parameters)
            {
                [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            };
        }

        var signed = await SignRequestAsync(
            server.Client, discovery, parameters, hostedAt: HostedRequestObject.OriginalString);
        var query = new Dictionary<string, string> { [AuthorizationRequest.Parameters.ClientId] = signed.ClientId };

        if (transport == Transport.RequestObject)
        {
            query[AuthorizationRequest.Parameters.Request] = signed.RequestObject;
        }
        else
        {
            server.HostedRequests.Content = signed.RequestObject;
            query[AuthorizationRequest.Parameters.RequestUri] = HostedRequestObject.OriginalString;
        }

        return query;
    }

    private static async Task<Uri> RedirectOfAsync(
        HttpClient client, DiscoveryDocument discovery, Dictionary<string, string> query)
    {
        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query), TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode == HttpStatusCode.SeeOther,
            $"/authorize answered {(int)response.StatusCode}: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        return new Uri(TestServerAddress.BaseAddress, response.Headers.Location!);
    }

    /// <summary>A host variant whose signed-in users the test decides; it starts with none.</summary>
    private sealed class Server : IAsyncDisposable
    {
        private readonly WebApplicationFactory<Program> _host;

        public Server(TestFactory factory)
        {
            _host = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(EndUser));
                services.Replace(ServiceDescriptor.Singleton<ISecureHttpFetcher>(HostedRequests));
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(Clock));
            }));
            Client = _host.CreateClient(new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                BaseAddress = TestServerAddress.BaseAddress,
            });
        }

        public HttpClient Client { get; }
        public ShiftedClock Clock { get; } = new();
        public MutableAuthSessionService EndUser { get; } = new(TimeProvider.System);
        public HostedContent HostedRequests { get; } = new();

        public ValueTask DisposeAsync() => _host.DisposeAsync();
    }

    /// <summary>The system clock, moved forward by the test.</summary>
    private sealed class ShiftedClock : TimeProvider
    {
        private TimeSpan _shift;

        public void Advance(TimeSpan by) => _shift += by;

        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + _shift;
    }

    /// <summary>Stands for the relying party's site that hosts the request object.</summary>
    private sealed class HostedContent : ISecureHttpFetcher
    {
        public string? Content { get; set; }

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
            => Task.FromResult<Result<T, OidcError>>((T)(object)Content!);
    }
}
