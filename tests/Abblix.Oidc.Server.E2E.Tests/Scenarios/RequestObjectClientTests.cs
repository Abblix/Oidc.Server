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
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// Where a request with a request object names its client: beside the object (RFC 9101 section 5) and inside it
/// (sections 4 and 6.3).
/// </summary>
public class RequestObjectClientTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    private const string HostedAddress = "https://client.example.com/request.jwt";

    /// <summary>Whom a client_id or a signature belongs to; the poster is the client that authenticated.</summary>
    public enum Named
    {
        Nobody,
        Poster,
        Other,
    }

    /// <summary>
    /// RFC 9126 section 2.1 requires client_id in a pushed request; section 3 exempts only a form carrying "request",
    /// whose step 3 compares the authenticated client with the object's client_id claim.
    /// </summary>
    [Theory]
    // Section 2.1: client_id "is similarly required in a pushed authorization request"
    [InlineData(false, Named.Nobody, false, Named.Nobody, Named.Nobody, ErrorCodes.UnauthorizedClient)]
    // Section 2.1: the authenticated client naming itself
    [InlineData(false, Named.Poster, false, Named.Nobody, Named.Nobody, null)]
    [InlineData(false, Named.Other, false, Named.Nobody, Named.Nobody, ErrorCodes.InvalidRequest)]
    // Section 3: the object alone, naming the authenticated client
    [InlineData(false, Named.Nobody, true, Named.Poster, Named.Poster, null)]
    [InlineData(true, Named.Nobody, true, Named.Poster, Named.Poster, null)]
    // Section 3 step 3: the object alone, signed with the authenticated client's key, naming another client
    [InlineData(false, Named.Nobody, true, Named.Other, Named.Poster, ErrorCodes.InvalidRequestObject)]
    // Section 3 step 3: the object alone, another client's own
    [InlineData(false, Named.Nobody, true, Named.Other, Named.Other, ErrorCodes.InvalidRequestObject)]
    // Section 3 step 3: the object alone naming no client, merged over the outer parameters and processed strictly
    [InlineData(false, Named.Nobody, true, Named.Nobody, Named.Poster, ErrorCodes.InvalidRequestObject)]
    [InlineData(true, Named.Nobody, true, Named.Nobody, Named.Poster, ErrorCodes.InvalidRequestObject)]
    // Section 3: the object beside a client_id of another client than the one that authenticated
    [InlineData(false, Named.Other, true, Named.Poster, Named.Poster, ErrorCodes.InvalidRequest)]
    // RFC 9101 section 6.3: the client_id parameter and claim "MUST be identical"
    [InlineData(false, Named.Poster, true, Named.Nobody, Named.Poster, ErrorCodes.InvalidRequestObject)]
    [InlineData(true, Named.Poster, true, Named.Nobody, Named.Poster, ErrorCodes.InvalidRequestObject)]
    public async Task A_pushed_request_is_accepted_only_for_the_client_that_authenticated(
        bool strict, Named formClientId, bool withObject, Named claimClientId, Named signer, string? expectedError)
    {
        await using var host = StartHost(strict);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var other = await RegisterBasicClientAsync(client, discovery);
        var claim = claimClientId == Named.Other ? other.ClientId : null;
        var poster = await RegisterBasicClientAsync(client, discovery, claim, claimClientId != Named.Nobody);

        var signed = signer == Named.Other ? other : poster;
        var form = withObject
            ? new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
            }
            : CodeRequestParameters();
        if (formClientId != Named.Nobody)
        {
            form[AuthorizationRequest.Parameters.ClientId] =
                (formClientId == Named.Other ? other : poster).ClientId;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.PushedAuthorizationRequestEndpoint!)
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Authorization = BasicAuthenticationOf(poster);
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertAnsweredAsync(response, expectedError, HttpStatusCode.Created);
    }

    /// <summary>
    /// RFC 9126 section 3: "request" alone is a complete pushed request, also for a host whose handler leaves the
    /// authentication to the validation.
    /// </summary>
    [Theory]
    [InlineData(false, Named.Poster, Named.Poster, null)]
    [InlineData(true, Named.Poster, Named.Poster, null)]
    [InlineData(false, Named.Other, Named.Poster, ErrorCodes.InvalidRequestObject)]
    [InlineData(false, Named.Nobody, Named.Poster, ErrorCodes.InvalidRequestObject)]
    // Another client's own object, which only the comparison with the authenticated client refuses
    [InlineData(false, Named.Other, Named.Other, ErrorCodes.InvalidRequest)]
    [InlineData(true, Named.Other, Named.Other, ErrorCodes.InvalidRequest)]
    public async Task A_pushed_object_alone_is_read_by_a_handler_built_without_an_authenticator(
        bool strict, Named claimClientId, Named signer, string? expectedError)
    {
        await using var library = StartHost(strict);
        await using var host = library.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Replace(ServiceDescriptor.Scoped<IPushedAuthorizationHandler>(provider =>
                new PushedAuthorizationHandler(
                    provider.GetRequiredService<IAuthorizationRequestFetcher>(),
                    provider.GetRequiredService<IPushedAuthorizationRequestValidator>(),
                    provider.GetRequiredService<IPushedAuthorizationRequestProcessor>())))));
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var other = await RegisterBasicClientAsync(client, discovery);
        var claim = claimClientId == Named.Other ? other.ClientId : null;
        var poster = await RegisterBasicClientAsync(client, discovery, claim, claimClientId != Named.Nobody);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.PushedAuthorizationRequestEndpoint!)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.Request] =
                    (signer == Named.Other ? other : poster).RequestObject,
            }),
        };
        request.Headers.Authorization = BasicAuthenticationOf(poster);
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertAnsweredAsync(response, expectedError, HttpStatusCode.Created);
    }

    /// <summary>
    /// RFC 9101 section 5: client_id is REQUIRED beside a request object, by value and by reference.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_request_object_without_a_client_id_beside_it_is_an_invalid_request(bool byValue)
    {
        await using var host = StartHost(strict: false);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, CodeRequestParameters());

        using var response = await AuthorizeAsync(client, discovery, byValue
            ? new() { [AuthorizationRequest.Parameters.Request] = signed.RequestObject }
            : new() { [AuthorizationRequest.Parameters.RequestUri] = HostedAddress });

        await AssertAnsweredAsync(response, ErrorCodes.InvalidRequest, HttpStatusCode.SeeOther);
    }

    /// <summary>
    /// RFC 9101 section 6.3: "The client ID values in the "client_id" request parameter and in the Request Object
    /// "client_id" claim MUST be identical".
    /// </summary>
    [Theory]
    [InlineData(false, Named.Poster, false, null)]
    [InlineData(true, Named.Poster, false, null)]
    [InlineData(false, Named.Poster, true, null)]
    [InlineData(false, Named.Nobody, false, ErrorCodes.InvalidRequestObject)]
    [InlineData(true, Named.Nobody, false, ErrorCodes.InvalidRequestObject)]
    [InlineData(false, Named.Other, false, ErrorCodes.InvalidRequestObject)]
    [InlineData(false, Named.Nobody, true, ErrorCodes.InvalidRequestObject)]
    public async Task A_signed_request_object_names_the_client_named_beside_it(
        bool strict, Named claimClientId, bool byReference, string? expectedError)
    {
        var served = new ServedRequestObject();
        await using var host = StartHost(strict, served);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeRequestParameters();
        if (claimClientId == Named.Other)
            parameters[AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId;
        var signed = await SignRequestAsync(
            client, discovery, parameters, HostedAddress, withClientId: claimClientId != Named.Nobody);

        served.Content = signed.RequestObject;
        using var response = await AuthorizeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [byReference ? AuthorizationRequest.Parameters.RequestUri : AuthorizationRequest.Parameters.Request] =
                byReference ? HostedAddress : signed.RequestObject,
        });

        await AssertAnsweredAsync(response, expectedError, HttpStatusCode.SeeOther);
    }

    /// <summary>
    /// An unsecured object may leave its client to the client_id beside it: OpenID Connect Core 1.0 section 6.1 has
    /// them match "if present", and asks for iss only "If signed". A pushed one may not (RFC 9126 section 3 step 3), nor
    /// one processed strictly, where the parameter outside is ignored.
    /// </summary>
    [Theory]
    [InlineData(false, false, true, false, null)]
    [InlineData(false, true, true, false, ErrorCodes.InvalidRequestObject)]
    [InlineData(false, true, true, true, null)]
    [InlineData(true, false, true, false, ErrorCodes.InvalidRequestObject)]
    [InlineData(false, false, false, false, null)]
    [InlineData(false, true, false, false, ErrorCodes.InvalidRequestObject)]
    [InlineData(true, false, false, false, ErrorCodes.InvalidRequestObject)]
    public async Task An_unsecured_request_object_may_name_no_client_only_at_the_authorization_endpoint(
        bool strict, bool pushed, bool namesIssuer, bool namesClient, string? expectedError)
    {
        await using var host = StartHost(strict);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var claims = new JsonObject();
        foreach (var (name, value) in CodeRequestParameters())
            claims[name] = value;
        if (namesIssuer)
            claims[JwtClaimTypes.Issuer] = TestConstants.ConfidentialClientId;
        if (namesClient)
            claims[AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId;

        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.Request] = UnsignedRequestObject.Of(claims),
        };
        if (pushed)
            parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        using var response = pushed
            ? await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters)
            : await AuthorizeAsync(client, discovery, parameters);

        await AssertAnsweredAsync(
            response, expectedError, pushed ? HttpStatusCode.Created : HttpStatusCode.SeeOther);
    }

    /// <summary>
    /// OpenID Connect Core 1.0 section 6.1: "parameters MAY also be passed using the OAuth 2.0 request syntax even when a
    /// Request Object is used".
    /// </summary>
    [Fact]
    public async Task An_unsecured_request_object_naming_only_the_state_is_served_for_the_client_beside_it()
    {
        const string state = "s";
        await using var host = StartHost(strict: false);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);

        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, GeneratePkcePair().Challenge);
        parameters.Remove(AuthorizationRequest.Parameters.State);
        parameters[AuthorizationRequest.Parameters.Request] = UnsignedRequestObject.Of(
            new JsonObject { [AuthorizationRequest.Parameters.State] = state });
        using var response = await AuthorizeAsync(client, discovery, parameters);

        await AssertAnsweredAsync(response, null, HttpStatusCode.SeeOther);
        var answer = System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal(state, answer[ResponseParameters.State]);
        Assert.NotNull(answer[ResponseParameters.Code]);
    }

    /// <summary>
    /// The client beside such an object is held to what it committed to: RFC 9101 section 10.5 and OpenID Connect
    /// Dynamic Client Registration 1.0 section 2 (request_object_signing_alg).
    /// </summary>
    [Theory]
    [InlineData(false, null, null)]
    [InlineData(true, null, ErrorCodes.InvalidRequestObject)]
    [InlineData(false, SigningAlgorithms.RS256, ErrorCodes.InvalidRequestObject)]
    public async Task An_unsecured_request_object_naming_nobody_is_held_to_what_its_client_registered(
        bool requireSignedRequestObject, string? requestObjectSigningAlgorithm, string? expectedError)
    {
        await using var host = StartHost(strict: false);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await SignRequestAsync(client, discovery, CodeRequestParameters(), registeredWith: new JsonObject
        {
            [RegistrationMembers.RequireSignedRequestObject] = requireSignedRequestObject,
            [RegistrationMembers.RequestObjectSigningAlg] = requestObjectSigningAlgorithm,
        });

        var parameters = CodeFlowParameters(registered.ClientId, GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.Request] = UnsignedRequestObject.Of(
            new JsonObject { [AuthorizationRequest.Parameters.State] = "s" });
        using var response = await AuthorizeAsync(client, discovery, parameters);

        await AssertAnsweredAsync(response, expectedError, HttpStatusCode.SeeOther);
    }

    private static Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client, DiscoveryDocument discovery, Dictionary<string, string> parameters)
        => client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

    private static async Task AssertAnsweredAsync(
        HttpResponseMessage response, string? expectedError, HttpStatusCode success)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        if (expectedError is null)
        {
            Assert.True(response.StatusCode == success, $"answered {(int)response.StatusCode}: {raw}");
            Assert.DoesNotContain($"{ResponseParameters.Error}=", response.Headers.Location?.OriginalString ?? "");
            return;
        }

        Assert.True(
            response.StatusCode == HttpStatusCode.BadRequest,
            $"answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        Assert.Equal(expectedError, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    private static Task<SignedRequest> RegisterBasicClientAsync(
        HttpClient client, DiscoveryDocument discovery, string? claimClientId = null, bool withClientId = true)
    {
        var parameters = CodeRequestParameters();
        if (claimClientId is not null)
            parameters[AuthorizationRequest.Parameters.ClientId] = claimClientId;

        return SignRequestAsync(client, discovery, parameters, registeredWith: new JsonObject
        {
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretBasic,
        }, withClientId: withClientId);
    }

    // RFC 6749 section 2.3.1: the id and secret are each encoded before the pair is Base64 encoded
    private static AuthenticationHeaderValue BasicAuthenticationOf(SignedRequest poster) => new(
        TokenTypes.Basic,
        Convert.ToBase64String(Encoding.UTF8.GetBytes(
            $"{Uri.EscapeDataString(poster.ClientId)}:{Uri.EscapeDataString(poster.ClientSecret)}")));

    private WebApplicationFactory<Program> StartHost(bool strict, ISecureHttpFetcher? served = null)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.PostConfigure<OidcOptions>(options => options.IgnoreParametersOutsideRequestObject = strict);
            if (served is not null)
                services.Replace(ServiceDescriptor.Singleton(served));
        }));

    private static HttpClient CreateClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    /// <summary>Stands in for the client's web server behind request_uri.</summary>
    private sealed class ServedRequestObject : ISecureHttpFetcher
    {
        public string? Content { get; set; }

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
            => Task.FromResult<Result<T, OidcError>>((T)(object)Content!);
    }
}
