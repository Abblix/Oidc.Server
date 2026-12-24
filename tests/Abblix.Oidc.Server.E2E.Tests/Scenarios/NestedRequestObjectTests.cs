// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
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
/// RFC 9101 section 4: ""request" and "request_uri" parameters MUST NOT be included in Request Objects." Section 7
/// names the error for an object that breaks it: "invalid_request_object The request parameter contains an invalid
/// Request Object." At the pushed authorization request endpoint the rule applies through RFC 9126 section 2.1 step 3,
/// "Validate the pushed request as it would an authorization request sent to the authorization endpoint", and
/// section 3, "The rules for processing, signing, and encryption of the Request Object as defined in JAR [RFC9101]
/// apply".
/// </summary>
public class NestedRequestObjectTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    private const string RequestObjectAddress = "https://client.example.com/request.jwt";

    /// <summary>Where the request object arrives.</summary>
    public enum Arrival
    {
        /// <summary>At the authorization endpoint, passed by value in the request parameter.</summary>
        AuthorizeByValue,

        /// <summary>At the authorization endpoint, fetched from the request_uri.</summary>
        AuthorizeByReference,

        /// <summary>At the pushed authorization request endpoint, in the request parameter, validated as at the
        /// authorization endpoint (RFC 9126 section 2.1 step 3).</summary>
        Pushed,
    }

    public static TheoryData<Arrival, bool, string?> NestedMemberRows()
    {
        string?[] members =
        [
            null,
            """{ "request": "eyJhbGciOiJub25lIn0.e30." }""",
            """{ "request": null }""",
            """{ "request_uri": "https://client.example.com/another.jwt" }""",
            """{ "request_uri": "/another.jwt" }""",
            """{ "request_uri": null }""",
        ];

        var rows = new TheoryData<Arrival, bool, string?>();
        var combinations =
            from arrival in Enum.GetValues<Arrival>()
            from strict in new[] { false, true }
            from member in members
            select (arrival, strict, member);

        foreach (var (arrival, strict, member) in combinations)
            rows.Add(arrival, strict, member);

        return rows;
    }

    /// <summary>
    /// A request object including request or request_uri is refused with invalid_request_object on arrival, at the
    /// authorization endpoint before any end-user interaction and at the pushed authorization request endpoint, merged
    /// over the outer parameters and processed strictly; the same object without either member is served.
    /// </summary>
    [Theory]
    [MemberData(nameof(NestedMemberRows))]
    public async Task A_request_object_including_request_or_request_uri_is_invalid_on_arrival(
        Arrival arrival, bool strict, string? member)
    {
        using var response = await SendAsync(arrival, strict, member);

        if (member is null)
        {
            if (arrival == Arrival.Pushed)
                Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            else
                Assert.NotNull(System.Web.HttpUtility.ParseQueryString(
                    response.Headers.Location?.Query ?? "")[ResponseParameters.Code]);
            return;
        }

        await AssertRefusedAsync(response, ErrorCodes.InvalidRequestObject);
    }

    /// <summary>
    /// A request_uri sent beside the object rather than inside it is the request's own fault, which has its
    /// invalid_request (RFC 9126 section 2.1 at the pushed authorization request endpoint, RFC 9101 section 5 at the
    /// authorization endpoint), whether the outer parameters are merged or ignored.
    /// </summary>
    [Theory]
    [InlineData(Arrival.AuthorizeByValue, false)]
    [InlineData(Arrival.AuthorizeByValue, true)]
    [InlineData(Arrival.Pushed, false)]
    [InlineData(Arrival.Pushed, true)]
    public async Task A_request_uri_beside_a_request_object_is_an_invalid_request(Arrival arrival, bool strict)
    {
        using var response = await SendAsync(arrival, strict, member: null, beside: RequestObjectAddress);

        await AssertRefusedAsync(response, ErrorCodes.InvalidRequest);
    }

    private static async Task AssertRefusedAsync(HttpResponseMessage response, string errorCode)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(errorCode, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    private async Task<HttpResponseMessage> SendAsync(
        Arrival arrival, bool strict, string? member, string? beside = null)
    {
        var served = new ServedRequestObject();
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services
            .Replace(ServiceDescriptor.Singleton<ISecureHttpFetcher>(served))
            .PostConfigure<OidcOptions>(options => options.IgnoreParametersOutsideRequestObject = strict)));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await SignRequestAsync(
            client, discovery, CodeRequestParameters(), hostedAt: RequestObjectAddress);

        var claims = member is null ? [] : JsonNode.Parse(member)!.AsObject();
        claims[JwtClaimTypes.Issuer] = registered.ClientId;
        claims[AuthorizationRequest.Parameters.ClientId] = registered.ClientId;
        foreach (var (name, value) in CodeRequestParameters())
            claims[name] = value;
        var requestObject = UnsignedRequestObject.Of(claims);

        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = registered.ClientId,
        };
        if (beside is not null)
            parameters[AuthorizationRequest.Parameters.RequestUri] = beside;

        if (arrival == Arrival.AuthorizeByReference)
        {
            served.Content = requestObject;
            parameters[AuthorizationRequest.Parameters.RequestUri] = RequestObjectAddress;
        }
        else
        {
            parameters[AuthorizationRequest.Parameters.Request] = requestObject;
        }

        if (arrival != Arrival.Pushed)
        {
            return await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters),
                TestContext.Current.CancellationToken);
        }

        parameters[ClientRequest.Parameters.ClientSecret] = registered.ClientSecret;
        return await FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint!, parameters);
    }

    // Stands in for the client's web server behind request_uri.
    private sealed class ServedRequestObject : ISecureHttpFetcher
    {
        public string? Content { get; set; }

        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
            => Task.FromResult<Result<T, OidcError>>((T)(object)Content!);
    }
}
