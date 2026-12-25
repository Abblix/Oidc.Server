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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// JSON a parser accepts and the server cannot keep is refused at the endpoint the client sent it to, before anything
// is stored for the request.
public class RequestJsonTests(TestFactory factory) : TestBase(factory)
{
    public enum Endpoint
    {
        Authorization,
        PushedAuthorization,
        DeviceAuthorization,
        BackChannelAuthentication,
    }

    private const string RepeatedMember =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"1.00"},"k":1,"k":2}]""";

    private const string RepeatedNestedMember =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"1.00"},"n":{"k":1,"k":2}}]""";

    private const string RepeatedMemberInsideAnArray =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"1.00"},"n":[{"m":[{"k":1,"k":2}]}]}]""";

    private const string ExponentBeyondAnInteger =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"1.00"},"limits":[{"k":1e99999999999}]}]""";

    public static readonly MatrixTheoryData<Endpoint, string> UnreadableDetails =
        new(
            Enum.GetValues<Endpoint>(),
            [
                RepeatedMember,
                RepeatedNestedMember,
                RepeatedMemberInsideAnArray,
                ExponentBeyondAnInteger,
                DetailNested(25),
                DetailNested(63),
            ]);

    public static readonly MatrixTheoryData<Endpoint, string> UnkeptClaims = new(
        [Endpoint.Authorization, Endpoint.PushedAuthorization, Endpoint.BackChannelAuthentication],
        [
            """{"userinfo":{"address":{"value":{"k":1,"k":2}}}}""",
            """{"id_token":{"address":{"values":["a",{"n":[{"k":1,"k":2}]}]}}}""",
            """{"userinfo":{"address":{"value":1e400}}}""",
            """{"id_token":{"address":{"values":[{"k":[-1e400]}]}}}""",
            AddressNested(25),
        ]);

    // RFC 9396 section 5 has the server refuse authorization details it cannot process with
    // invalid_authorization_details.
    [Theory]
    [MemberData(nameof(UnreadableDetails))]
    public async Task AnAuthorizationDetailTheServerCannotKeep_IsRefused(Endpoint endpoint, string authorizationDetails)
        => Assert.Equal(
            ErrorCodes.InvalidAuthorizationDetails,
            await SendAsync(endpoint, AuthorizationRequest.Parameters.AuthorizationDetails, authorizationDetails));

    // The claims of a request object are read before its parameters, and a name repeated at any depth ends that reading
    [Theory]
    [InlineData(RepeatedMember)]
    [InlineData(RepeatedNestedMember)]
    [InlineData(RepeatedMemberInsideAnArray)]
    public async Task ARequestObjectRepeatingAMemberOfAnAuthorizationDetail_IsAnInvalidRequestObject(string details)
        => Assert.Equal(ErrorCodes.InvalidRequestObject, await SendRequestObjectAsync(details));

    // The control of the rows above: the same request object with each name given once gets a code
    [Fact]
    public async Task ARequestObjectNamingEachMemberOnce_IsAccepted()
        => Assert.Null(await SendRequestObjectAsync(DetailNested(2)));

    // The in-memory server passes on what the Minimal API binding throws, so that host has its rows in BindingTests
#if !MINIMAL_API_TRANSPORT
    // RFC 8259 section 8.2: half of a surrogate pair is no Unicode character, so the parameter is refused as it is read
    [Theory]
    [InlineData(Endpoint.PushedAuthorization)]
    [InlineData(Endpoint.DeviceAuthorization)]
    [InlineData(Endpoint.BackChannelAuthentication)]
    public async Task AnAuthorizationDetailHoldingHalfASurrogatePair_IsAnInvalidRequest(Endpoint endpoint)
        => Assert.Equal(
            ErrorCodes.InvalidRequest,
            await SendAsync(
                endpoint, AuthorizationRequest.Parameters.AuthorizationDetails, """[{"type":"a","k":"\ud800"}]"""));
#endif

    // RFC 8259 lets an implementation limit the range of numbers (section 6) and the depth of nesting (section 9), and
    // says "The names within an object SHOULD be unique" (section 4).
    [Theory]
    [MemberData(nameof(UnkeptClaims))]
    public async Task ARequestedClaimValueTheServerCannotKeep_IsAnInvalidRequest(Endpoint endpoint, string claims)
        => Assert.Equal(
            ErrorCodes.InvalidRequest, await SendAsync(endpoint, AuthorizationRequest.Parameters.Claims, claims));

    public static readonly TheoryData<string, string> WithinTheLimits = new()
    {
        { AuthorizationRequest.Parameters.Claims, """{"userinfo":{"address":{"value":1e308}}}""" },
        { AuthorizationRequest.Parameters.Claims, AddressNested(24) },
        { AuthorizationRequest.Parameters.AuthorizationDetails, DetailNested(24) },
    };

    // What a pushed request asks for is stored with it and then with the code, and read back for each answer
    [Theory]
    [MemberData(nameof(WithinTheLimits))]
    public async Task AParameterWithinTheLimits_ReachesTheToken(string parameter, string value)
    {
        await using var host = Factory.WithWebHostBuilder(_ => { });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var pkce = GeneratePkcePair();
        var credentials = new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };
        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, pkce.Challenge);
        parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        parameters[parameter] = value;

        using var pushed = await FormPostHelpers.PostFormAsync(
            client, discovery.PushedAuthorizationRequestEndpoint!, parameters);
        using var authorized = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [AuthorizationRequest.Parameters.RequestUri] = JsonNode.Parse(
                    await pushed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!
                    [AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
            }),
            TestContext.Current.CancellationToken);
        using var token = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, new Dictionary<string, string>(credentials)
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] =
                    HttpUtility.ParseQueryString(authorized.Headers.Location!.Query)[ResponseParameters.Code]!,
                [TokenRequest.Parameters.CodeVerifier] = pkce.Verifier,
                [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            });

        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
    }

    public static readonly TheoryData<string, string> NestedAsDeepAsAParameterIsRead = new()
    {
        { AuthorizationRequest.Parameters.Claims, AddressNested(61) },
        { AuthorizationRequest.Parameters.AuthorizationDetails, DetailNested(63) },
    };

    // The parameters outside a request object processed strictly are compared with it (RFC 9101 section 6.3)
    [Theory]
    [MemberData(nameof(NestedAsDeepAsAParameterIsRead))]
    public async Task AParameterBesideARequestObjectNestedTooDeeply_IsAnInvalidRequestObject(
        string parameter, string value)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options => options.IgnoreParametersOutsideRequestObject = true)));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.RequestObjectSigningAlg] = SigningAlgorithms.None,
        });
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        var claims = new JsonObject();
        foreach (var (name, text) in CodeFlowParameters(clientId, GeneratePkcePair().Challenge))
            claims[name] = text;

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = clientId,
                [AuthorizationRequest.Parameters.Request] = UnsecuredObject(claims.ToJsonString()),
                [parameter] = value,
            }),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidRequestObject, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // The error of an authorization request whose request object holds the details alone
    private async Task<string?> SendRequestObjectAsync(string authorizationDetails)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.RequestObjectSigningAlg] = SigningAlgorithms.None,
        });
        var parameters = CodeFlowParameters(
            registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>(),
            GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.Request] = UnsecuredObject(
            $$"""{"{{AuthorizationRequest.Parameters.AuthorizationDetails}}":{{authorizationDetails}}}""");

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        return response.StatusCode == HttpStatusCode.SeeOther
            ? HttpUtility.ParseQueryString(response.Headers.Location!.Query)[ResponseParameters.Error]
            : await ErrorResponseReader.ErrorCodeOf(response);
    }

    private static string UnsecuredObject(string claims)
        => string.Join(
            '.',
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes($$"""{"alg":"{{SigningAlgorithms.None}}"}""")),
            Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims)),
            string.Empty);

    private static string AddressNested(int levels)
        => """{"userinfo":{"address":{"value":""" + Nested(levels) + "}}}";

    // The entry is the first of the levels
    private static string DetailNested(int levels)
        => """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"1.00"},"k":"""
            + Nested(levels - 1) + "}]";

    private static string Nested(int levels)
        => string.Concat(Enumerable.Repeat("""{"k":""", levels)) + "1" + new string('}', levels);

    // The error the endpoint answers with, or null
    private async Task<string?> SendAsync(Endpoint endpoint, string parameter, string value)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Replace(
                ServiceDescriptor.Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>())));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray(
                GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization, GrantTypes.Ciba),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Poll,
            [RegistrationMembers.AuthorizationDetailsTypes] = new JsonArray(TestConstants.PaymentInitiationType),
        });
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();

        // An endpoint ignores the parameters it does not know (RFC 6749 section 3.2)
        var parameters = CodeFlowParameters(clientId, GeneratePkcePair().Challenge);
        parameters[parameter] = value;

        if (endpoint == Endpoint.Authorization)
        {
            using var answer = await client.GetAsync(
                QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);

            var answered = HttpUtility.ParseQueryString(answer.Headers.Location!.Query);
            Assert.True(
                (answered[ResponseParameters.Code] ?? answered[ResponseParameters.Error]) is not null, answered.ToString());
            return answered[ResponseParameters.Error];
        }

        parameters[ClientRequest.Parameters.ClientSecret] =
            registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>();
        if (endpoint == Endpoint.BackChannelAuthentication)
            parameters[BackChannelAuthenticationRequest.Parameters.LoginHint] = ReachableUserDeviceHandler.Subject;

        using var response = await FormPostHelpers.PostFormAsync(client, AddressOf(endpoint, discovery)!, parameters);
        if (response.IsSuccessStatusCode)
            return null;

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        return await ErrorResponseReader.ErrorCodeOf(response);
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static Uri? AddressOf(Endpoint endpoint, DiscoveryDocument discovery) => endpoint switch
    {
        Endpoint.Authorization => discovery.AuthorizationEndpoint,
        Endpoint.PushedAuthorization => discovery.PushedAuthorizationRequestEndpoint,
        Endpoint.DeviceAuthorization => discovery.DeviceAuthorizationEndpoint,
        Endpoint.BackChannelAuthentication => discovery.BackChannelAuthenticationEndpoint,
        _ => throw new ArgumentOutOfRangeException(nameof(endpoint)),
    };
}
