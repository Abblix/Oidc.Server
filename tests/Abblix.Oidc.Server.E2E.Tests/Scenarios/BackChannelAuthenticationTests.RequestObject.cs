// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// CIBA Core 1.0 section 7.1.1: "The Issuer claim MUST be the client_id of the OAuth Client".
public partial class BackChannelAuthenticationTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_request_object_is_issued_by_the_client_that_authenticated(bool byAnotherClient)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.Request] = UnsignedRequestObject.Of(new JsonObject
                {
                    [JwtClaimTypes.Issuer] = byAnotherClient ? TestConstants.ConfidentialClientId : ciba.ClientId,
                }),
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.True(
            response.StatusCode == (byAnotherClient ? HttpStatusCode.BadRequest : HttpStatusCode.OK),
            $"{(int)response.StatusCode}: {body}");
        if (byAnotherClient)
            Assert.Equal(ErrorCodes.InvalidRequest, body[ResponseParameters.Error]!.GetValue<string>());
    }

    /// <summary>
    /// CIBA Core 1.0 section 7.2 has the client authenticated first, and section 13 has no invalid_request_object.
    /// </summary>
    [Theory]
    [InlineData(true, ErrorCodes.InvalidRequest)]
    [InlineData(false, ErrorCodes.UnauthorizedClient)]
    public async Task An_unreadable_request_object_is_answered_after_the_client_authenticated(
        bool authenticated, string expected)
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.Request] = "no object at all",
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = authenticated ? ciba.ClientSecret : "another secret",
            });

        var body = await ReadJsonAsync(response);
        Assert.Equal(expected, body[ResponseParameters.Error]!.GetValue<string>());
    }

    public enum HostPart
    {
        FetcherBuildingARequestOfItsOwn,
        HandlerBuiltWithoutAnAuthenticator,
    }

    [Theory]
    [InlineData(HostPart.FetcherBuildingARequestOfItsOwn, true)]
    [InlineData(HostPart.FetcherBuildingARequestOfItsOwn, false)]
    [InlineData(HostPart.HandlerBuiltWithoutAnAuthenticator, true)]
    [InlineData(HostPart.HandlerBuiltWithoutAnAuthenticator, false)]
    public async Task The_issuer_of_a_request_object_is_compared_behind_a_part_of_the_host(
        HostPart part, bool byAnotherClient)
    {
        await using var ciba = CreateCibaHost();
        await using var host = ciba.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            if (part == HostPart.FetcherBuildingARequestOfItsOwn)
            {
                services.Decorate<IBackChannelAuthenticationRequestFetcher, RebuildingFetcher>();
            }
            else
            {
                services.Replace(ServiceDescriptor.Scoped<IBackChannelAuthenticationHandler>(provider =>
                    new BackChannelAuthenticationHandler(
                        provider.GetRequiredService<IBackChannelAuthenticationRequestFetcher>(),
                        provider.GetRequiredService<IBackChannelAuthenticationRequestValidator>(),
                        provider.GetRequiredService<IBackChannelAuthenticationRequestProcessor>())));
            }
        }));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterCibaClientAsync(client, discovery);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.BackChannelAuthenticationEndpoint!,
            new Dictionary<string, string>
            {
                [CibaParameters.Scope] = Scopes.OpenId,
                [CibaParameters.LoginHint] = LoginHint,
                [CibaParameters.Request] = UnsignedRequestObject.Of(new JsonObject
                {
                    [JwtClaimTypes.Issuer] = byAnotherClient ? TestConstants.ConfidentialClientId : registered.ClientId,
                }),
                [ClientRequest.Parameters.ClientId] = registered.ClientId,
                [ClientRequest.Parameters.ClientSecret] = registered.ClientSecret,
            });

        var body = await ReadJsonAsync(response);
        Assert.Equal(
            byAnotherClient ? ErrorCodes.InvalidRequest : null,
            body[ResponseParameters.Error]?.GetValue<string>());
    }

    [Fact]
    public async Task An_assertion_valid_once_serves_a_host_whose_validator_authenticates_the_client()
    {
        await using var ciba = CreateCibaHost();
        await using var host = ciba.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.PostConfigure<OidcOptions>(options =>
                options.Clients = [..options.Clients, ProfiledClient(BackchannelTokenDeliveryModes.Poll)]);
            services.Replace(ServiceDescriptor
                .Scoped<IBackChannelAuthenticationRequestValidator, AuthenticatingValidator>());
        }));

        using var response = await StartWithAssertionAsync(host, CreateClientFor(host));

        var body = await ReadJsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode}: {body}");
    }

    /// <summary>A host's fetcher that hands on a request it builds itself.</summary>
    private sealed class RebuildingFetcher(IBackChannelAuthenticationRequestFetcher inner)
        : IBackChannelAuthenticationRequestFetcher
    {
        public Task<Result<BackChannelAuthenticationRequest, OidcError>> FetchAsync(
            BackChannelAuthenticationRequest request)
            => inner.FetchAsync(new BackChannelAuthenticationRequest
            {
                Scope = request.Scope,
                LoginHint = request.LoginHint,
                Request = request.Request,
            });
    }

    /// <summary>A host's validator that authenticates the client itself.</summary>
    private sealed class AuthenticatingValidator(IClientAuthenticator authenticator)
        : IBackChannelAuthenticationRequestValidator
    {
        public async Task<Result<ValidBackChannelAuthenticationRequest, OidcError>> ValidateAsync(
            BackChannelAuthenticationRequest request, ClientRequest clientRequest)
            => await authenticator.TryAuthenticateClientAsync(clientRequest) is { } client
                ? new ValidBackChannelAuthenticationRequest(
                    request, client, TimeSpan.FromMinutes(1), null, null, [], [], null)
                : new OidcError(ErrorCodes.UnauthorizedClient, "The client is not authorized");
    }

    [Fact]
    public async Task A_null_scope_in_a_request_object_is_answered_as_a_request_naming_none()
    {
        await using var host = CreateCibaHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ciba = await RegisterCibaClientAsync(client, discovery);

        var withNull = await AnswerToAsync(CibaParameters.Request, UnsignedRequestObject.Of(new JsonObject
        {
            [JwtClaimTypes.Issuer] = ciba.ClientId,
            [CibaParameters.Scope] = null,
        }));
        var withNone = await AnswerToAsync(null, null);

        Assert.Equal(withNone, withNull);
        return;

        async Task<(HttpStatusCode, string?)> AnswerToAsync(string? name, string? value)
        {
            var parameters = new Dictionary<string, string>
            {
                [CibaParameters.LoginHint] = LoginHint,
                [ClientRequest.Parameters.ClientId] = ciba.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ciba.ClientSecret,
            };
            if (name is not null)
                parameters[name] = value!;

            using var response = await FormPostHelpers.PostFormAsync(
                client, discovery.BackChannelAuthenticationEndpoint!, parameters);
            var body = await ReadJsonAsync(response);
            return (response.StatusCode, body[ResponseParameters.Error]?.GetValue<string>());
        }
    }
}
