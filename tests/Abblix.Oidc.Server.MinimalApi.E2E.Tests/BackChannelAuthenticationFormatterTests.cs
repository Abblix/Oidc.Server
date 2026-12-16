// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Net.Http.Headers;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using ClientParameters = Abblix.Oidc.Server.Model.ClientRequest.Parameters;
using Abblix.Oidc.Server.E2E.Tests;

namespace Abblix.Oidc.Server.MinimalApi.E2E.Tests;

// A client failing authentication is refused earlier by the validator; the 401 and 403 arms belong to a
// device handler refusing an authenticated client, so these tests replace the handler, not the secrets.
public sealed class BackChannelAuthenticationFormatterTests(TestFactory factory) : IClassFixture<TestFactory>
{
    private const string LoginHint = "someone@example.com";

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestFactory.BaseAddress,
        });

    private WebApplicationFactory<Program> HostRefusingWith(OidcError refusal)
        => factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Replace(ServiceDescriptor.Scoped<IUserDeviceAuthenticationHandler>(
                    _ => new RefusingUserDeviceHandler(refusal)))));

    // The host's default confidential client declares no CIBA grant or delivery mode, so validation would
    // refuse its request long before the device handler is consulted.
    private static async Task<(string ClientId, string Secret)> RegisterCibaClientAsync(
        HttpClient client, JsonObject discovery, string authMethod = ClientAuthenticationMethods.ClientSecretPost)
    {
        var response = await client.PostAsync(
            OidcFlows.Endpoint(discovery, ConfigurationResponse.Parameters.RegistrationEndpoint),
            JsonContent.Create(new JsonObject
            {
                [ClientRegistrationRequest.Parameters.ClientName] = $"ciba-{Guid.NewGuid():N}",
                [ClientRegistrationRequest.Parameters.ResponseTypes] = new JsonArray(),
                [ClientRegistrationRequest.Parameters.GrantTypes] = new JsonArray { GrantTypes.Ciba },
                [ClientRegistrationRequest.Parameters.TokenEndpointAuthMethod] = authMethod,
                [ClientRegistrationRequest.Parameters.BackChannelTokenDeliveryMode] =
                    BackchannelTokenDeliveryModes.Poll,
            }),
            TestContext.Current.CancellationToken);

        var body = await ReadJsonAsync(response);
        Assert.True(response.IsSuccessStatusCode, $"registering a CIBA client failed: {(int)response.StatusCode} {body}");

        var clientId = body[ClientRegistrationResponse.Parameters.ClientId];
        var secret = body[ClientRegistrationResponse.Parameters.ClientSecret];
        Assert.NotNull(clientId);
        Assert.NotNull(secret);

        return (clientId.GetValue<string>(), secret.GetValue<string>());
    }

    private static Dictionary<string, string> RequestFor((string ClientId, string Secret) ciba) => new()
    {
        [ClientParameters.ClientId] = ciba.ClientId,
        [ClientParameters.ClientSecret] = ciba.Secret,
        [CibaParameters.Scope] = Scopes.OpenId,
        [CibaParameters.LoginHint] = LoginHint,
    };

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var node = JsonNode.Parse(raw);
        Assert.NotNull(node);

        return node.AsObject();
    }

    [Fact]
    public async Task A_device_handler_refusing_the_client_answers_401_with_a_bearer_challenge()
    {
        await using var host = HostRefusingWith(
            new OidcError(ErrorCodes.UnauthorizedClient, "this client may not reach that user"));
        var client = CreateClientFor(host);
        var discovery = await client.FetchDiscoveryAsync();
        var endpoint = OidcFlows.Endpoint(
            discovery, ConfigurationResponse.Parameters.BackchannelAuthenticationEndpoint);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var response = await client.PostFormAsync(endpoint, RequestFor(ciba));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        // The credentials went in the body, not the Authorization header, so the challenge names Bearer.
        var challenge = Assert.Single(response.Headers.GetValues(HeaderNames.WWWAuthenticate));
        Assert.StartsWith(TokenTypes.Bearer, challenge, StringComparison.Ordinal);
        Assert.Contains(TestConstants.Issuer, challenge, StringComparison.Ordinal);

        var body = await ReadJsonAsync(response);
        var error = body[ErrorResponse.Parameters.Error];
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.AccessDenied, error.GetValue<string>());
    }

    // RFC 6749 section 5.2: the challenge names the scheme the client attempted.
    [Fact]
    public async Task The_challenge_names_the_scheme_the_client_actually_used()
    {
        await using var host = HostRefusingWith(
            new OidcError(ErrorCodes.UnauthorizedClient, "this client may not reach that user"));
        var client = CreateClientFor(host);
        var discovery = await client.FetchDiscoveryAsync();
        var endpoint = OidcFlows.Endpoint(
            discovery, ConfigurationResponse.Parameters.BackchannelAuthenticationEndpoint);
        // A client may authenticate only the way it registered: Basic from a client_secret_post client is
        // refused by the validator, and the challenge branch under test never runs.
        var ciba = await RegisterCibaClientAsync(
            client, discovery, ClientAuthenticationMethods.ClientSecretBasic);

        var credentials = Convert.ToBase64String(
            Encoding.UTF8.GetBytes($"{ciba.ClientId}:{ciba.Secret}"));
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(TokenTypes.Basic, credentials);

        var response = await client.PostFormAsync(endpoint, new Dictionary<string, string>
        {
            [CibaParameters.Scope] = Scopes.OpenId,
            [CibaParameters.LoginHint] = LoginHint,
        });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        var challenge = Assert.Single(response.Headers.GetValues(HeaderNames.WWWAuthenticate));
        Assert.StartsWith(TokenTypes.Basic, challenge, StringComparison.Ordinal);
    }

    // A user's refusal is a 403 with no challenge, since retrying with other credentials would not help.
    [Fact]
    public async Task A_device_handler_reporting_the_user_declined_answers_403_without_a_challenge()
    {
        await using var host = HostRefusingWith(
            new OidcError(ErrorCodes.AccessDenied, "the user declined on their device"));
        var client = CreateClientFor(host);
        var discovery = await client.FetchDiscoveryAsync();
        var endpoint = OidcFlows.Endpoint(
            discovery, ConfigurationResponse.Parameters.BackchannelAuthenticationEndpoint);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var response = await client.PostFormAsync(endpoint, RequestFor(ciba));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains(HeaderNames.WWWAuthenticate));

        var body = await ReadJsonAsync(response);
        var error = body[ErrorResponse.Parameters.Error];
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.AccessDenied, error.GetValue<string>());
    }

    // A request that names nobody to reach is refused before the device handler, on the plain 400 arm.
    [Fact]
    public async Task A_request_that_names_nobody_is_refused_with_400_and_no_challenge()
    {
        var client = CreateClientFor(factory);
        var discovery = await client.FetchDiscoveryAsync();
        var endpoint = OidcFlows.Endpoint(
            discovery, ConfigurationResponse.Parameters.BackchannelAuthenticationEndpoint);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var form = RequestFor(ciba);
        form.Remove(CibaParameters.LoginHint);

        var response = await client.PostFormAsync(endpoint, form);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(response.Headers.Contains(HeaderNames.WWWAuthenticate));

        var body = await ReadJsonAsync(response);
        Assert.False(string.IsNullOrEmpty(body[ErrorResponse.Parameters.Error]?.GetValue<string>()));
    }

    // A class rather than a mock: an end-to-end suite asserts composition, so what it registers must be
    // something the container constructs like any other registration.
    private sealed class RefusingUserDeviceHandler(OidcError refusal) : IUserDeviceAuthenticationHandler
    {
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Major Code Smell", "S1172",
            Justification = "The parameters belong to the interface; this stand-in answers the same way at every tenant.")]
        public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
            TenantDefinition tenant,
            ValidBackChannelAuthenticationRequest request)
            => Task.FromResult<Result<AuthSession, OidcError>>(refusal);
    }
}
