// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 7591 sections 2, 3.1.1 and 3.2.1: a trusted statement's metadata wins over the body, is kept
// through an RFC 7592 update, and the statement is returned unmodified.
public partial class ClientManagementTests
{
    private const string LegitRedirectUri = "https://legit.example.com/cb";
    private const string AttackerRedirectUri = "https://attacker.example.net/cb";

    [Fact]
    public async Task A_trusted_statements_redirect_uri_is_the_one_registered()
    {
        await using var host = CreateStatementHost();
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var statement = await TrustedStatementIssuer.IssueAsync(new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray(LegitRedirectUri),
            [RequestMembers.ClientUri] = "https://legit.example.com",
        });
        var metadata = StatementClientMetadata(AttackerRedirectUri);
        metadata[RequestMembers.SoftwareStatement] = statement;

        var registered = await RegisterClientAsync(client, discovery, metadata);

        Assert.Equal([LegitRedirectUri], RedirectUrisOf(registered));
        Assert.Equal("https://legit.example.com", registered[RequestMembers.ClientUri]!.GetValue<string>());
        Assert.Equal(statement, registered[RequestMembers.SoftwareStatement]!.GetValue<string>());

        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var read = await ReadJsonAsync(await client.SendAsync(
            Request(
                HttpMethod.Get,
                new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>()),
                registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>()),
            TestContext.Current.CancellationToken));
        Assert.Equal([LegitRedirectUri], RedirectUrisOf(read));
        Assert.Equal(statement, read[RequestMembers.SoftwareStatement]!.GetValue<string>());

        var refused = await AuthorizeAsync(client, discovery, clientId, AttackerRedirectUri);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Null(refused.Headers.Location);

        var answered = await AuthorizeAsync(client, discovery, clientId, LegitRedirectUri);
        Assert.True(
            answered.StatusCode is HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"{(int)answered.StatusCode}: {await answered.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}");
        Assert.Equal(LegitRedirectUri, answered.Headers.Location!.GetLeftPart(UriPartial.Path));
    }

    [Fact]
    public async Task An_update_keeps_the_redirect_uri_the_statement_fixed()
    {
        await using var host = CreateStatementHost();
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = StatementClientMetadata(LegitRedirectUri);
        var statement = await TrustedStatementIssuer.IssueAsync(new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray(LegitRedirectUri),
        });
        metadata[RequestMembers.SoftwareStatement] = statement;
        var registered = await RegisterClientAsync(client, discovery, metadata);
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var configurationUri = new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>());

        var replacement = StatementClientMetadata(AttackerRedirectUri);
        replacement[RequestMembers.ClientId] = clientId;
        replacement[RequestMembers.ClientName] = "renamed";
        var update = Request(
            HttpMethod.Put,
            configurationUri,
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(replacement);
        var updateResponse = await client.SendAsync(update, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);
        var updated = await ReadJsonAsync(updateResponse);

        Assert.Equal([LegitRedirectUri], RedirectUrisOf(updated));
        Assert.Equal("renamed", updated[RequestMembers.ClientName]!.GetValue<string>());
        Assert.Equal(statement, updated[RequestMembers.SoftwareStatement]!.GetValue<string>());

        var read = await ReadJsonAsync(await client.SendAsync(
            Request(HttpMethod.Get, configurationUri, updated[ResponseMembers.RegistrationAccessToken]!.GetValue<string>()),
            TestContext.Current.CancellationToken));
        Assert.Equal([LegitRedirectUri], RedirectUrisOf(read));

        var refused = await AuthorizeAsync(client, discovery, clientId, AttackerRedirectUri);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    // RFC 7592 section 2.2 has an update carry back what was read, so a statement sent back is the
    // stored one, not a new one to judge, even after it expires.
    [Fact]
    public async Task An_update_sending_back_the_registered_statement_is_served_after_it_expires()
    {
        var clock = new FakeTimeProvider(TimeProvider.System.GetUtcNow());
        await using var host = CreateStatementHost(configureServices: services =>
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock)));
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var statement = await TrustedStatementIssuer.IssueAsync(
            new JsonObject { [RequestMembers.RedirectUris] = new JsonArray(LegitRedirectUri) },
            expiresAt: clock.GetUtcNow().AddMinutes(10));
        var metadata = StatementClientMetadata(LegitRedirectUri);
        metadata[RequestMembers.SoftwareStatement] = statement;
        var registered = await RegisterClientAsync(client, discovery, metadata);

        clock.Advance(TimeSpan.FromDays(1));
        var replacement = StatementClientMetadata(LegitRedirectUri);
        replacement[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        replacement[RequestMembers.SoftwareStatement] = statement;
        var update = Request(
            HttpMethod.Put,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>()),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(replacement);
        var updateResponse = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);
        Assert.Equal(statement, (await ReadJsonAsync(updateResponse))[RequestMembers.SoftwareStatement]!.GetValue<string>());
    }

    [Fact]
    public async Task An_empty_statement_registers_a_client_without_one()
    {
        await using var host = CreateStatementHost();
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = StatementClientMetadata(LegitRedirectUri);
        metadata[RequestMembers.SoftwareStatement] = string.Empty;
        var registered = await RegisterClientAsync(client, discovery, metadata);
        var configurationUri = new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>());

        var replacement = StatementClientMetadata(AttackerRedirectUri);
        replacement[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var update = Request(
            HttpMethod.Put,
            configurationUri,
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(replacement);
        var updateResponse = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);
        var updated = await ReadJsonAsync(updateResponse);
        Assert.Equal([AttackerRedirectUri], RedirectUrisOf(updated));
        Assert.Null(updated[RequestMembers.SoftwareStatement]);
    }

    [Fact]
    public async Task A_statements_redirect_uri_is_judged_as_the_registrations()
    {
        await using var host = CreateStatementHost();
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = StatementClientMetadata(LegitRedirectUri);
        metadata[RequestMembers.SoftwareStatement] = await TrustedStatementIssuer.IssueAsync(new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray("http://legit.example.com/cb"),
        });

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    // Open registration requiring a statement admits only what a trusted issuer vouches for, and trusts
    // the stored client, so its authorization error reaches the statement's address.
    [Fact]
    public async Task A_registration_requiring_a_trusted_statement_stores_a_trusted_client_with_its_values()
    {
        await using var host = CreateStatementHost(requireStatement: true, services =>
            services.Replace(ServiceDescriptor.Singleton<IRedirectUriTrustPolicy, RedirectUriTrustPolicy>()));
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.False(host.Services.GetRequiredService<IOptions<OidcOptions>>().Value.RequireInitialAccessToken);
        var metadata = StatementClientMetadata(AttackerRedirectUri);
        metadata[RequestMembers.SoftwareStatement] = await TrustedStatementIssuer.IssueAsync(new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray(LegitRedirectUri),
        });

        var registered = await RegisterClientAsync(client, discovery, metadata);
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();

        var stored = await FindStoredClientAsync(host, clientId);
        Assert.Equal([new Uri(LegitRedirectUri)], stored.RedirectUris);
        Assert.Equal(ClientTrust.Trusted, stored.Trust);

        var toAttacker = await AuthorizeAsync(client, discovery, clientId, AttackerRedirectUri, UnsupportedChallengeMethod);
        Assert.Equal(HttpStatusCode.BadRequest, toAttacker.StatusCode);
        Assert.Null(toAttacker.Headers.Location);

        var toLegit = await AuthorizeAsync(client, discovery, clientId, LegitRedirectUri, UnsupportedChallengeMethod);
        Assert.StartsWith(LegitRedirectUri, toLegit.Headers.Location?.OriginalString);
    }

    // The host's grant types bind a statement's values as they bind the body's.
    [Fact]
    public async Task Under_open_registration_a_statement_adding_client_credentials_is_refused()
    {
        await using var host = CreateStatementHost(configureServices: WithoutHostSets);
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = ConfidentialStatementClientMetadata();
        metadata[RequestMembers.SoftwareStatement] = await TrustedStatementIssuer.IssueAsync(new JsonObject
        {
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials),
        });

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    // The statement sets the member to null, and the default empty list still leaves the client no resource.
    [Fact]
    public async Task Under_open_registration_a_statement_naming_no_resource_leaves_the_client_with_none()
    {
        await using var host = CreateStatementHost(configureServices: WithoutHostSets);
        var client = CreateStatementClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = ConfidentialStatementClientMetadata();
        metadata[RequestMembers.SoftwareStatement] = await TrustedStatementIssuer.IssueAsync(new JsonObject
        {
            [RequestMembers.AllowedResources] = null,
        });

        var registered = await RegisterClientAsync(client, discovery, metadata);

        var stored = await FindStoredClientAsync(host, registered[ResponseMembers.ClientId]!.GetValue<string>());
        Assert.Equal([GrantTypes.AuthorizationCode], stored.EffectiveGrantTypes);
        Assert.Equal([], stored.AllowedResources!);
        Assert.Equal(ClientTrust.Untrusted, stored.Trust);
    }

    // The server's default grant types and resources for new clients, not the sets this host names
    private static void WithoutHostSets(IServiceCollection services)
        => services.PostConfigure<OidcOptions>(options =>
        {
            var defaults = new NewClientOptions();
            options.NewClientOptions = options.NewClientOptions with
            {
                AllowedGrantTypes = defaults.AllowedGrantTypes,
                AllowedResources = defaults.AllowedResources,
            };
        });

    // Authenticating with a secret lets the client hold the client credentials grant.
    private static JsonObject ConfidentialStatementClientMetadata()
    {
        var metadata = StatementClientMetadata(LegitRedirectUri);
        metadata[RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretBasic;
        return metadata;
    }

    // RFC 7636 section 4.4.1 answers an unsupported code_challenge_method with an authorization error
    // at the client's redirect URI, where the server may send it there.
    private const string UnsupportedChallengeMethod = "S384";

    private static async Task<ClientInfo> FindStoredClientAsync(WebApplicationFactory<Program> host, string clientId)
    {
        using var scope = host.Services.CreateScope();
        var found = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>()
            .FindClientAsync(TestTenant.Of(host.Services), clientId);
        return found.GetSuccess();
    }

    private WebApplicationFactory<Program> CreateStatementHost(
        bool requireStatement = false,
        Action<IServiceCollection>? configureServices = null)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            TrustedStatementIssuer.TrustIn(services);
            services.PostConfigure<OidcOptions>(options =>
                options.SoftwareStatement.RequireSoftwareStatement = requireStatement);
            configureServices?.Invoke(services);
        }));

    private static HttpClient CreateStatementClient(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static JsonObject StatementClientMetadata(string redirectUri) => new()
    {
        [RequestMembers.ClientName] = "statement-client",
        [RequestMembers.RedirectUris] = new JsonArray(redirectUri),
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.None,
    };

    private static string[] RedirectUrisOf(JsonObject registration)
        => registration[ResponseMembers.RedirectUris]!.AsArray().Select(uri => uri!.GetValue<string>()).ToArray();

    private static Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        string redirectUri,
        string codeChallengeMethod = CodeChallengeMethods.S256)
    {
        var parameters = CodeFlowParameters(clientId, GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = redirectUri;
        parameters[AuthorizationRequest.Parameters.CodeChallengeMethod] = codeChallengeMethod;
        return client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
            TestContext.Current.CancellationToken);
    }
}
