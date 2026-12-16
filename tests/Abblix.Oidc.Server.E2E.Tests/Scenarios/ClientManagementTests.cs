// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mime;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using System.Reflection;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Abblix.Jwt;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using Xunit;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 7592 client configuration endpoint. What matters is who is let through: a registration access
// token is bound to one client, so no other client's token may read, rewrite or delete a registration.
public partial class ClientManagementTests(TestFactory factory) : TestBase(factory)
{
    private const string ErrorMember = ErrorResponse.Parameters.Error;

    private const string DescriptionMember = ErrorResponse.Parameters.ErrorDescription;

    private const string VendorTier = "x_vendor_tier";

    // The member every size test pads with: named once so the boundary cases and the oversized cases
    // measure the same document rather than two that happen to look alike.
#if !MINIMAL_API_TRANSPORT
    private const string VendorPad = "x_vendor_blob";
#endif

    private static JsonObject NewClientMetadata(string clientName) => new()
    {
        [RequestMembers.ClientName] = clientName,
        [RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback"),
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
    };

    private sealed record Registration(string ClientId, string AccessToken, Uri ConfigurationUri);

    private static async Task<Registration> RegisterAsync(
        HttpClient client, DiscoveryDocument discovery, string clientName)
    {
        var registered = await RegisterClientAsync(client, discovery, NewClientMetadata(clientName));

        return new Registration(
            registered[ResponseMembers.ClientId]!.GetValue<string>(),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>(),
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute));
    }

    // Which resources a client reaches is the server's policy, not the client's choice
    [Theory]
    [InlineData(RequestMembers.AllowedResources, TestConstants.OtherApiResource)]
    [InlineData(RequestMembers.TokenExchangeAudiences, "https://elsewhere.example.com")]
    public async Task A_registration_reaching_beyond_what_the_host_grants_is_refused(string member, string value)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("reaching-beyond-the-grant");
        metadata[member] = new JsonArray(value);

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    [Fact]
    public async Task A_registration_naming_neither_is_given_what_the_host_grants()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "given-the-grant");

        var read = await ReadJsonAsync(await client.SendAsync(
            Request(HttpMethod.Get, registration.ConfigurationUri, registration.AccessToken),
            TestContext.Current.CancellationToken));

        Assert.Equal(TestConstants.ApiResource, Assert.Single(read[ResponseMembers.AllowedResources]!.AsArray())!.GetValue<string>());
        Assert.Equal(
            TestConstants.ExchangeAudience,
            Assert.Single(read[ResponseMembers.TokenExchangeAudiences]!.AsArray())!.GetValue<string>());
    }

    // An update replaces the metadata whole, so a client that narrowed its list gets the host's back
    [Fact]
    public async Task An_update_naming_neither_is_given_what_the_host_grants()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("narrowed-then-updated");
        metadata[RequestMembers.AllowedResources] = new JsonArray();
        var registered = await RegisterClientAsync(client, discovery, metadata);
        Assert.Empty(registered[ResponseMembers.AllowedResources]!.AsArray());

        var updated = NewClientMetadata("narrowed-then-updated");
        updated[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var update = Request(
            HttpMethod.Put,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(updated);
        var response = await ReadJsonAsync(await client.SendAsync(update, TestContext.Current.CancellationToken));

        Assert.Equal(
            TestConstants.ApiResource,
            Assert.Single(response[ResponseMembers.AllowedResources]!.AsArray())!.GetValue<string>());
    }

    [Fact]
    public async Task An_update_widening_the_allowed_resources_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "widening-on-update");
        var updated = NewClientMetadata("widening-on-update");
        updated[RequestMembers.ClientId] = registration.ClientId;
        updated[RequestMembers.AllowedResources] = new JsonArray(TestConstants.ApiResource, TestConstants.OtherApiResource);

        var update = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        update.Content = JsonContent.Create(updated);
        var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    // RFC 7591 section 3.2.2 answers a value the server does not support with invalid_client_metadata
    [Theory]
    [InlineData(RequestMembers.IdTokenSignedResponseAlg, "XS256")]
    [InlineData(RequestMembers.AuthorizationSignedResponseAlg, SigningAlgorithms.None)]
    [InlineData(RequestMembers.RequestObjectSigningAlg, "XS256")]
    [InlineData(RequestMembers.TokenEndpointAuthMethod, "no_such_method")]
    [InlineData(RequestMembers.PostLogoutRedirectUris, "https://client.example.com/logout#fragment")]
    public async Task An_unsupported_metadata_value_is_invalid_client_metadata(string member, string value)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata($"unsupported-{member}");
        metadata[member] = member == RequestMembers.PostLogoutRedirectUris ? new JsonArray(value) : value;

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    // RFC 7592 section 2.2 treats an omitted field as a null one, so a JSON null gets the member's default
    [Theory]
    [InlineData(RequestMembers.ResponseTypes)]
    [InlineData(RequestMembers.GrantTypes)]
    [InlineData(RequestMembers.ApplicationType)]
    [InlineData(RequestMembers.TokenEndpointAuthMethod)]
    [InlineData(RequestMembers.PostLogoutRedirectUris)]
    public async Task A_null_member_is_read_as_omitted(string member)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata($"null-{member}");
        metadata[member] = null;

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        AssertDefault(member, await ReadJsonAsync(response));
    }

    [Fact]
    public async Task A_null_member_in_an_update_is_read_as_omitted()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("null-on-update");
        metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken);
        var registered = await RegisterClientAsync(client, discovery, metadata);

        var updated = NewClientMetadata("null-on-update");
        updated[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        updated[RequestMembers.ResponseTypes] = null;
        updated[RequestMembers.GrantTypes] = null;

        var update = Request(
            HttpMethod.Put,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(updated);
        var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await ReadJsonAsync(response);
        AssertDefault(RequestMembers.ResponseTypes, body);
        AssertDefault(RequestMembers.GrantTypes, body);
    }

    private static void AssertDefault(string member, JsonObject body)
    {
        JsonNode expected = member switch
        {
            RequestMembers.ResponseTypes => new JsonArray(ResponseTypes.Code),
            RequestMembers.GrantTypes => new JsonArray(GrantTypes.AuthorizationCode),
            RequestMembers.ApplicationType => ApplicationTypes.Web,
            RequestMembers.TokenEndpointAuthMethod => ClientAuthenticationMethods.ClientSecretBasic,
            RequestMembers.PostLogoutRedirectUris => new JsonArray(),
            _ => throw new ArgumentOutOfRangeException(nameof(member), member, "No default is known for the member"),
        };

        Assert.True(JsonNode.DeepEquals(expected, body[member]), $"{member}: {body[member]?.ToJsonString() ?? "absent"}");
    }

    [Fact]
    public async Task A_null_response_type_is_invalid_client_metadata()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("null-response-type");
        metadata[RequestMembers.ResponseTypes] = new JsonArray((JsonNode?)null);

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    [Fact]
    public async Task An_unknown_application_type_with_only_a_post_logout_uri_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("post-logout-only-unknown-type");
        metadata.Remove(RequestMembers.RedirectUris);
        metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba);
        metadata[RequestMembers.ResponseTypes] = new JsonArray();
        metadata[RequestMembers.ApplicationType] = "service";
        metadata[RequestMembers.PostLogoutRedirectUris] = new JsonArray("https://client.example.com/logout");

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    // RFC 7591 section 3.2.2 keeps unapproved_software_statement for one "not approved for use"
    [Fact]
    public async Task A_software_statement_to_a_server_trusting_no_issuer_is_unapproved()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("unusable-software-statement");
        metadata[RequestMembers.SoftwareStatement] = "not.a.statement";

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            ErrorCodes.UnapprovedSoftwareStatement,
            (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    // RFC 7591 section 2.1 pairs authorization_code with the code response type: a server "SHOULD take
    // steps to ensure that a client cannot register itself into an inconsistent state"
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode, false, HttpStatusCode.BadRequest)]
    [InlineData(GrantTypes.AuthorizationCode, true, HttpStatusCode.BadRequest)]
    [InlineData(GrantTypes.ClientCredentials, false, HttpStatusCode.Created)]
    [InlineData(GrantTypes.ClientCredentials, true, HttpStatusCode.OK)]
    public async Task A_grant_type_is_registered_only_with_the_response_type_it_pairs_with(
        string grantType, bool onUpdate, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata($"no-response-type-{grantType}-{onUpdate}");
        metadata[RequestMembers.GrantTypes] = new JsonArray(grantType);
        metadata[RequestMembers.ResponseTypes] = new JsonArray();

        var response = await RegisterOrUpdateAsync(
            client, discovery, metadata, onUpdate, $"no-response-type-{grantType}-{onUpdate}");

        var body = await ReadJsonAsync(response);
        // The body of a success carries the registration's credentials, so only the error is quoted
        Assert.True(response.StatusCode == expected, $"{(int)response.StatusCode}: {body[DescriptionMember]}");
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ErrorMember]!.GetValue<string>());
    }

    // RFC 7591 section 3.2.2 answers a scope neither the tenant nor its resources declare as invalid metadata
    [Theory]
    [InlineData(TestConstants.ApiScope, false, HttpStatusCode.Created)]
    [InlineData(TestConstants.ApiScope, true, HttpStatusCode.OK)]
    [InlineData("no_such_scope", false, HttpStatusCode.BadRequest)]
    [InlineData("no_such_scope", true, HttpStatusCode.BadRequest)]
    public async Task A_client_registers_with_the_scopes_a_resource_declares_and_no_other(
        string scope, bool onUpdate, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata($"resource-scope-{scope}-{onUpdate}");
        metadata[RequestMembers.Scope] = $"{Scopes.OpenId} {scope}";

        var response = await RegisterOrUpdateAsync(
            client, discovery, metadata, onUpdate, $"resource-scope-{scope}-{onUpdate}");

        var body = await ReadJsonAsync(response);
        // The body of a success carries the registration's credentials, so only the error is quoted
        Assert.True(response.StatusCode == expected, $"{(int)response.StatusCode}: {body[DescriptionMember]}");
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ErrorMember]!.GetValue<string>());
    }

    private static async Task<HttpResponseMessage> RegisterOrUpdateAsync(
        HttpClient client, DiscoveryDocument discovery, JsonObject metadata, bool onUpdate, string clientName)
    {
        if (!onUpdate)
        {
            return await client.PostAsJsonAsync(
                discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);
        }

        var registration = await RegisterAsync(client, discovery, clientName);
        metadata[RequestMembers.ClientId] = registration.ClientId;
        var update = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        update.Content = JsonContent.Create(metadata);
        return await client.SendAsync(update, TestContext.Current.CancellationToken);
    }

    // OpenID Connect Core 1.0 section 9: client_secret_jwt keys the HMAC with the client_secret,
    // so such a client registers no keys
    [Fact]
    public async Task A_client_secret_jwt_client_registers_without_keys_and_authenticates_with_its_secret()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = NewClientMetadata("client-secret-jwt-without-keys");
        metadata[RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretJwt;
        metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials);
        metadata[RequestMembers.ResponseTypes] = new JsonArray();

        var registered = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);
        var body = await ReadJsonAsync(registered);
        Assert.True(registered.StatusCode == HttpStatusCode.Created, $"{(int)registered.StatusCode}: {body[DescriptionMember]}");

        var clientId = body[ResponseMembers.ClientId]!.GetValue<string>();
        var assertion = await ClientSecretJwtAssertion.IssueWithSecretAsync(
            clientId, body[ResponseMembers.ClientSecret]!.GetValue<string>(), discovery.Issuer.OriginalString);

        using var token = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = assertion,
            });

        // The token response carries the access token, so only the error is quoted
        var tokenBody = await ReadJsonAsync(token);
        Assert.True(token.StatusCode == HttpStatusCode.OK, $"{(int)token.StatusCode}: {tokenBody[ErrorMember]}");
    }

    // RFC 7592 section 2.2 requires client_id to be "the same as its currently issued client identifier"
    [Theory]
    [InlineData(RequestMembers.TokenEndpointAuthMethod, "no_such_method")]
    [InlineData(RequestMembers.ClientId, "another-client")]
    public async Task An_invalid_value_in_an_update_is_invalid_client_metadata(string member, string value)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, $"invalid-on-update-{member}");
        var updated = NewClientMetadata($"invalid-on-update-{member}");
        updated[RequestMembers.ClientId] = registration.ClientId;
        updated[member] = value;

        var update = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        update.Content = JsonContent.Create(updated);
        var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
    }

    private static HttpRequestMessage Request(HttpMethod method, Uri uri, string? accessToken)
    {
        var request = new HttpRequestMessage(method, uri);
        if (accessToken is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);

        return request;
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    // The validator requires a redirect URI only for grants that redirect: a constraint on the model
    // would refuse device-flow and CIBA clients, which have no user agent
    [Fact]
    public async Task A_redirecting_client_still_has_to_register_a_redirect_uri()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        // The metadata every other case here registers with, minus the one member under test - so what
        // differs between an accepted registration and this one is exactly the redirect URI.
        var metadata = NewClientMetadata("redirecting-without-a-uri");
        metadata.Remove(RequestMembers.RedirectUris);

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var body = await ReadJsonAsync(response);
        var error = body[ErrorMember];
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, error.GetValue<string>());
    }

    // [AllowedValues] on the model is not enforced for a JSON body,
    // so any string reaches the per-application-type switch
    [Fact]
    public async Task An_unknown_application_type_is_refused_rather_than_thrown_on()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("an-application-type-nobody-defined");
        metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba);
        metadata[RequestMembers.ResponseTypes] = new JsonArray();
        metadata[RequestMembers.ApplicationType] = "service";

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var body = await ReadJsonAsync(response);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ErrorMember]!.GetValue<string>());

        // The member by name: an operator reading "invalid_client_metadata" over a body carrying thirty
        // members has nothing to act on otherwise.
        Assert.Contains(
            RequestMembers.ApplicationType,
            body[DescriptionMember]!.GetValue<string>(),
            StringComparison.Ordinal);
    }

    // The deserializer lets an explicit null element through, and reading it faults the endpoint.
    // Unlike an absent member it was sent and names nothing, so it is refused.
    [Theory]
    [InlineData(RequestMembers.RedirectUris)]
    [InlineData(RequestMembers.PostLogoutRedirectUris)]
    [InlineData(RequestMembers.RequestUris)]
    public async Task A_null_element_in_a_uri_array_is_refused(string member)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata($"null-element-in-{member}");
        metadata[member] = new JsonArray((JsonNode?)null);

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // CIBA: the notification endpoint "MUST be an HTTPS URL", with no delivery mode too, or a stored
    // plain address would come into use once a mode is turned on
    [Fact]
    public async Task A_plain_http_notification_endpoint_is_refused_without_a_delivery_mode()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("notified-over-plain-http");
        metadata[RequestMembers.BackChannelClientNotificationEndpoint] = "http://client.example.com/cb";

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        // The control: the same body with an https endpoint registers, so the refusal is about the
        // scheme rather than about the member being present at all.
        var accepted = await client.PostAsJsonAsync(
            registrationEndpoint,
            AsHttps(NewClientMetadata("notified-over-https")),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // The refusal must name the member: the status alone stays green whichever member the message names
        var body = await ReadJsonAsync(response);
        var description = body[DescriptionMember]!.GetValue<string>();
        Assert.True(
            Regex.IsMatch(
                description,
                $@"(?<!\w){Regex.Escape(RequestMembers.BackChannelClientNotificationEndpoint)}(?!\w)",
                RegexOptions.None,
                TimeSpan.FromSeconds(1)),
            $"the refusal does not name the notification endpoint: {description}");
    }

    private static JsonObject AsHttps(JsonObject metadata)
    {
        metadata[RequestMembers.BackChannelClientNotificationEndpoint] = "https://client.example.com/cb";
        return metadata;
    }

    // Read from the model by type, so a URI member added later is covered without editing the test
    public static TheoryData<string, bool> UriMembers()
    {
        var data = new TheoryData<string, bool>();

        foreach (var property in typeof(ClientRegistrationRequest)
                     .GetProperties(BindingFlags.Public | BindingFlags.Instance)
                     .Where(p => p.PropertyType == typeof(Uri) || p.PropertyType == typeof(Uri[])))
        {
            var name = property.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? property.Name;
            data.Add(name, property.PropertyType == typeof(Uri[]));
        }

        return data;
    }

    // Driven through the endpoint: a unit test of the validator stays green with its DI registration removed
    [Theory]
    [MemberData(nameof(UriMembers))]
    public async Task No_uri_member_accepts_a_relative_value(string member, bool isArray)
    {
        const string Relative = "/somewhere";

        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata($"relative-{member}");
        metadata[member] = isArray ? new JsonArray(Relative) : Relative;

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        // The control: the same metadata WITHOUT the member registers, so the refusal is about the value.
        var accepted = await client.PostAsJsonAsync(
            registrationEndpoint,
            NewClientMetadata($"relative-control-{member}"),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // Matched as a whole token: redirect_uris sits inside post_logout_redirect_uris,
        // so a substring match would pass a refusal naming the wrong member
        var body = await ReadJsonAsync(response);
        var description = body[DescriptionMember]!.GetValue<string>();
        Assert.True(
            Regex.IsMatch(
                description,
                $@"(?<!\w){Regex.Escape(member)}(?!\w)",
                RegexOptions.None,
                TimeSpan.FromSeconds(1)),
            $"the refusal does not name {member}: {description}");
    }

    // A dot is legal in a URI scheme, so "host:8080/x" parses as absolute with the host as its scheme.
    // Rows are only members whose scheme is decided; the rest are checked for absoluteness alone.
    [Theory]
    [InlineData(RequestMembers.JwksUri, false)]
    [InlineData(RequestMembers.InitiateLoginUri, false)]
    [InlineData(RequestMembers.BackChannelLogoutUri, false)]
    [InlineData(RequestMembers.RedirectUris, true)]
    [InlineData(RequestMembers.PostLogoutRedirectUris, true)]
    public async Task No_uri_member_accepts_a_host_and_port_with_no_scheme(string member, bool isArray)
    {
        const string HostAndPort = "client.example.com:8080/callback";

        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata($"host-and-port-in-{member}");
        metadata[member] = isArray ? new JsonArray(HostAndPort) : HostAndPort;

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        // The control: the same metadata WITHOUT the member registers, so a refusal here is about the
        // value and not about a body this endpoint would have refused anyway.
        var control = NewClientMetadata($"control-for-{member}");
        var accepted = await client.PostAsJsonAsync(
            registrationEndpoint, control, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // Whether a redirect URI is required depends on the grant types; whether one is valid does not
    [Fact]
    public async Task A_redirect_uri_is_checked_even_for_a_client_that_needs_none()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("ciba-only-with-a-relative-callback");
        metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.Ciba);
        metadata[RequestMembers.ResponseTypes] = new JsonArray();
        metadata[RequestMembers.RedirectUris] = new JsonArray("/cb");

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var body = await ReadJsonAsync(response);
        var error = body[ErrorMember];
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRedirectUri, error.GetValue<string>());
    }

    // RFC 7591 section 2 makes jwks_uri a URL the server fetches: a relative one loads no keys,
    // and registration is the only moment the registrant can be told
    [Fact]
    public async Task A_relative_jwks_uri_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("keys-from-nowhere");
        metadata[RequestMembers.JwksUri] = "/.well-known/jwks.json";

        var registrationEndpoint = discovery.RegistrationEndpoint;
        Assert.NotNull(registrationEndpoint);

        var response = await client.PostAsJsonAsync(
            registrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var body = await ReadJsonAsync(response);
        var error = body[ErrorMember];
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, error.GetValue<string>());

        // The member, not just the code, since other validators answer invalid_client_metadata too
        var description = body[DescriptionMember];
        Assert.NotNull(description);
        Assert.Contains(
            RequestMembers.JwksUri, description.GetValue<string>(), StringComparison.Ordinal);
    }

    // An unmodelled member is kept for extensions but never echoed,
    // or the endpoint would mirror whatever a stranger posts at it
    [Fact]
    public async Task An_unmodelled_member_is_not_echoed_in_the_response()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("keeps-its-own-metadata");
        metadata[VendorTier] = "gold";

        var registered = await RegisterClientAsync(client, discovery, metadata);

        Assert.NotNull(registered[ResponseMembers.ClientId]);

        // The response is built from a separate type, so nothing the caller sent comes back by accident.
        // Asserted rather than assumed: the day someone builds the response from the request, this says so.
        Assert.Null(registered[VendorTier]);
    }

    // The response omits unmodelled members, so only an extension can see whether one survived
    private sealed class CapturingValidator : IClientRegistrationContextValidator
    {
        public IDictionary<string, JsonElement>? Seen { get; private set; }

        public Task<OidcError?> ValidateAsync(TenantDefinition tenant, ClientRegistrationValidationContext context)
        {
            Seen = context.Request.AdditionalMembers;
            return Task.FromResult<OidcError?>(null);
        }
    }

    // The validator joins through Decompose().AddLast: registering the contract directly would replace
    // the whole pipeline, and the test would pass over a host validating nothing
    [Fact]
    public async Task An_unmodelled_member_reaches_an_extension_point()
    {
        var capturing = new CapturingValidator();
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Decompose<IClientRegistrationContextValidator>()
                    .AddLast(ServiceDescriptor.Singleton<IClientRegistrationContextValidator>(capturing))));

        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("seen-by-an-extension");
        metadata[VendorTier] = "gold";

        await RegisterClientAsync(client, discovery, metadata);

        Assert.NotNull(capturing.Seen);
        Assert.True(capturing.Seen.TryGetValue(VendorTier, out var tier));
        Assert.Equal("gold", tier.GetString());

        // Only the unmodelled member is here: everything the core models was parsed into its own property,
        // and finding one of those here would mean the mapping had stopped working.
        Assert.Equal([VendorTier], capturing.Seen.Keys);

        // The pipeline this validator joined is still whole. Without this the test would stay green over a
        // host that validates nothing, and the added validator is exactly what could have caused that.
        var invalid = NewClientMetadata("no-redirect-uri");
        invalid.Remove(RequestMembers.RedirectUris);
        var refusal = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint, invalid, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refusal.StatusCode);
    }

    // RFC 7591 section 2 and OpenID Connect Dynamic Client Registration 1.0 section 3.2: unknown metadata
    // is ignored, so no count of it may refuse a registration
    [Fact]
    public async Task Many_unmodelled_members_are_ignored_rather_than_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("brings-a-lot");
        for (var i = 0; i < 256; i++)
            metadata[$"x_vendor_member_{i}"] = "value";

        var registered = await RegisterClientAsync(client, discovery, metadata);

        Assert.NotNull(registered[ResponseMembers.ClientId]);
    }

    // MVC's HTTP shape: the Minimal API transport throws on a binding failure under the in-memory
    // server, and its request-size limit is enforced only by Kestrel
#if !MINIMAL_API_TRANSPORT
    // Model binding materializes the unmodelled members ahead of every validator,
    // so only a bound applied before binding prevents the allocation
    [Fact]
    public async Task An_oversized_registration_body_is_refused_before_it_is_parsed()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("brings-too-much");
        metadata[VendorPad] = new string('a', 256 * 1024);

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);

        // The refusal carries the status alone
        Assert.Equal(
            string.Empty,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
#endif

    // Only Kestrel enforces the Minimal API transport's size limit,
    // so the in-memory server cannot see this boundary there
#if !MINIMAL_API_TRANSPORT
    // The body declares no length, so the server has to measure it. The overshoots 0 and 1 differ
    // by one byte, so the comparison cannot drift by one either way.
    [Theory]
    [InlineData(0, HttpStatusCode.Created)]
    [InlineData(1, HttpStatusCode.RequestEntityTooLarge)]
    public async Task A_body_at_the_boundary_is_decided_by_one_byte(int overshoot, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var limit = Factory.Services.GetRequiredService<IOptions<OidcOptions>>()
            .Value.MaxRegistrationRequestSize;
        Assert.NotNull(limit);

        var clientName = $"at-the-boundary-{overshoot}";

        // Everything the document costs apart from the padding, measured rather than counted by hand: the
        // point of the test is a single byte, so an assumption about the framing would decide the outcome.
        var probe = NewClientMetadata(clientName);
        probe[VendorPad] = string.Empty;
        var framing = Encoding.UTF8.GetByteCount(probe.ToJsonString());

        var metadata = NewClientMetadata(clientName);
        metadata[VendorPad] = new string('a', (int)(limit.Value - framing) + overshoot);

        var body = metadata.ToJsonString();
        Assert.Equal(limit.Value + overshoot, Encoding.UTF8.GetByteCount(body));

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.RegistrationEndpoint)
        {
            Content = new StringContent(body, Encoding.UTF8, MediaTypeNames.Application.Json),
        };

        // Chunked on purpose: a declared length is settled without reading, so it would exercise a
        // different comparison than the one this test is about.
        request.Content.Headers.ContentLength = null;
        request.Headers.TransferEncodingChunked = true;

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
    }

    // A declared length, unlike the chunked cases, reaches the comparison against the declaration.
    // That the body goes unread is not visible from here, so the answer is asserted.
    [Fact]
    public async Task A_body_declaring_a_length_over_the_bound_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var limit = Factory.Services.GetRequiredService<IOptions<OidcOptions>>()
            .Value.MaxRegistrationRequestSize;
        Assert.NotNull(limit);

        var metadata = NewClientMetadata("declares-too-much");
        metadata[VendorPad] = new string('a', (int)limit.Value);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.RegistrationEndpoint)
        {
            Content = new StringContent(
                metadata.ToJsonString(),
                Encoding.UTF8,
                MediaTypeNames.Application.Json),
        };

        // What separates this case from A_body_at_the_boundary_is_decided_by_one_byte, which strips the
        // header on purpose.
        Assert.NotNull(request.Content.Headers.ContentLength);

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(
            string.Empty,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
#endif

    // MVC only: the in-memory server cannot show the Minimal API size limit on an update
#if !MINIMAL_API_TRANSPORT
    // The update binds the same model ahead of the registration access token check,
    // so an unbounded one would be open to anyone
    [Fact]
    public async Task An_oversized_update_body_is_refused_before_it_is_bound()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "updates-too-much");

        var metadata = NewClientMetadata("updates-too-much");
        metadata[RequestMembers.ClientId] = registration.ClientId;
        metadata[VendorPad] = new string('a', 256 * 1024);

        using var request = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        request.Content = JsonContent.Create(metadata);

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }
#endif

    // RFC 7591 section 3.2.1 and RFC 7592 section 3: every response returns the registered metadata
    [Fact]
    public async Task Every_registered_member_comes_back_from_registration_read_and_update()
    {
        // A request object is encrypted to a key of the server, so its algorithm is accepted only with a server
        // encryption key that opens it; every other member needs no configuration of the host
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.PostConfigure<TestTenantSettings>(tenant => tenant.EncryptionKeys =
                [
                    JsonWebKeyFactory.CreateEllipticCurve(
                        EllipticCurveTypes.P256, EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW),
                ])));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        // Every member, each set apart from the server's default and from every other member, so a value returned
        // under the wrong name or left at its default fails
        var metadata = new JsonObject
        {
            [RequestMembers.ClientName] = "described",
            [RequestMembers.RedirectUris] = new JsonArray("com.example.client:/callback"),
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.Ciba),
            [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
            [RequestMembers.Scope] = $"{Scopes.OpenId} {Scopes.Profile}",
            [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RequestMembers.TokenEndpointAuthSigningAlg] = SigningAlgorithms.PS256,
            [RequestMembers.JwksUri] = "https://client.example.com/jwks",
            [RequestMembers.ApplicationType] = ApplicationTypes.Native,
            [RequestMembers.ClientUri] = "https://client.example.com/",
            [RequestMembers.PolicyUri] = "https://client.example.com/privacy",
            [RequestMembers.TosUri] = "https://client.example.com/terms",
            [RequestMembers.LogoUri] = "https://client.example.com/logo.png",
            [RequestMembers.Contacts] = new JsonArray("ops@client.example.com"),
            [RequestMembers.PostLogoutRedirectUris] = new JsonArray("com.example.client:/signed-out"),
            [RequestMembers.InitiateLoginUri] = "https://client.example.com/login",
            [RequestMembers.RequestUris] = new JsonArray("https://client.example.com/request"),
            [RequestMembers.DefaultMaxAge] = 300,
            [RequestMembers.RequireAuthTime] = true,
            [RequestMembers.DefaultAcrValues] = new JsonArray("urn:example:loa:2"),
            [RequestMembers.IdTokenSignedResponseAlg] = SigningAlgorithms.ES256,
            [RequestMembers.IdTokenEncryptedResponseAlg] = EncryptionAlgorithms.KeyManagement.RsaOaep256,
            [RequestMembers.IdTokenEncryptedResponseEnc] = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
            [RequestMembers.UserInfoSignedResponseAlg] = SigningAlgorithms.ES384,
            [RequestMembers.UserInfoEncryptedResponseAlg] = EncryptionAlgorithms.KeyManagement.RsaOaep,
            [RequestMembers.UserInfoEncryptedResponseEnc] = EncryptionAlgorithms.ContentEncryption.Aes128Gcm,
            [RequestMembers.IntrospectionSignedResponseAlg] = SigningAlgorithms.PS384,
            [RequestMembers.IntrospectionEncryptedResponseAlg] = EncryptionAlgorithms.KeyManagement.EcdhEs,
            [RequestMembers.IntrospectionEncryptedResponseEnc] = EncryptionAlgorithms.ContentEncryption.Aes192Gcm,
            [RequestMembers.AuthorizationSignedResponseAlg] = SigningAlgorithms.ES512,
            [RequestMembers.AuthorizationEncryptedResponseAlg] = EncryptionAlgorithms.KeyManagement.EcdhEsAes128KW,
            [RequestMembers.AuthorizationEncryptedResponseEnc] = EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
            [RequestMembers.RequestObjectSigningAlg] = SigningAlgorithms.PS512,
            [RequestMembers.RequestObjectEncryptionAlg] = EncryptionAlgorithms.KeyManagement.EcdhEsAes256KW,
            [RequestMembers.RequestObjectEncryptionEnc] = EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512,
            [RequestMembers.FrontChannelLogoutUri] = "https://client.example.com/fc-logout",
            [RequestMembers.FrontChannelLogoutSessionRequired] = false,
            [RequestMembers.BackChannelLogoutUri] = "https://client.example.com/bc-logout",
            [RequestMembers.BackChannelLogoutSessionRequired] = false,
            [RequestMembers.DpopBoundAccessTokens] = true,
            [RequestMembers.RequirePushedAuthorizationRequests] = true,
            [RequestMembers.RequireSignedRequestObject] = true,
            // A native client keeps PKCE (RFC 8252 section 8.1), so the false a confidential web client may state is
            // echoed by Only_a_confidential_web_client_registers_without_pkce
            [RequestMembers.PkceRequired] = true,
            [RequestMembers.OfflineAccess] = JsonSerializer.SerializeToNode(OfflineAccess.Disabled),
            [RequestMembers.AuthorizationDetailsTypes] = new JsonArray(TestConstants.PaymentInitiationType),
            [RequestMembers.TokenExchangeSubjectTokenTypes] = new JsonArray(TokenExchangeTokenTypes.AccessToken),
            [RequestMembers.TokenExchangeAudiences] = new JsonArray(TestConstants.ExchangeAudience),
            [RequestMembers.AllowedResources] = new JsonArray(TestConstants.ApiResource),
            [RequestMembers.BackChannelTokenDeliveryMode] = BackchannelTokenDeliveryModes.Ping,
            [RequestMembers.BackChannelClientNotificationEndpoint] = "https://client.example.com/ciba",
            [RequestMembers.BackChannelAuthenticationRequestSigningAlg] = SigningAlgorithms.ES256,
            [RequestMembers.BackChannelUserCodeParameter] = true,
            [RequestMembers.SoftwareId] = "described-software",
            [RequestMembers.SoftwareVersion] = "1.2.3",
        };

        var registered = await RegisterClientAsync(client, discovery, metadata);
        AssertEchoed(metadata, registered);

        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var configurationUri = new Uri(
            registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute);

        var read = await client.SendAsync(
            Request(HttpMethod.Get, configurationUri, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>()),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        AssertEchoed(metadata, await ReadJsonAsync(read));

        var updated = metadata.DeepClone().AsObject();
        updated[RequestMembers.ClientId] = clientId;
        updated[RequestMembers.PolicyUri] = "https://client.example.com/privacy-v2";
        var update = Request(
            HttpMethod.Put, configurationUri, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(updated);
        var updateResponse = await client.SendAsync(update, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);
        AssertEchoed(updated, await ReadJsonAsync(updateResponse), except: RequestMembers.ClientId);
    }

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(-1L)]
    public async Task A_maximum_authentication_age_no_duration_holds_is_refused(long seconds)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var metadata = NewClientMetadata("ageless");
        metadata[RequestMembers.DefaultMaxAge] = seconds;

        var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private static void AssertEchoed(JsonObject sent, JsonObject returned, string? except = null)
    {
        var differing = sent
            .Where(member => member.Key != except && !JsonNode.DeepEquals(member.Value, returned[member.Key]))
            .Select(member => $"{member.Key}: sent {member.Value?.ToJsonString()}, got {returned[member.Key]?.ToJsonString()}")
            .ToArray();

        Assert.Empty(differing);
    }

    [Fact]
    public async Task A_client_can_read_its_own_registration()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "reader");

        var response = await client.SendAsync(
            Request(HttpMethod.Get, registration.ConfigurationUri, registration.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await ReadJsonAsync(response);
        Assert.Equal(registration.ClientId, body[ResponseMembers.ClientId]!.GetValue<string>());
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, HttpStatusCode.BadRequest)]
    [InlineData(null, HttpStatusCode.OK)]
    [InlineData(ClientSecurityProfile.None, HttpStatusCode.OK)]
    public async Task An_update_is_judged_under_the_profile_the_host_holds_the_client_to(
        ClientSecurityProfile? hostHeldProfile,
        HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "held-by-the-host");
        var tenant = TestTenant.Of(Factory.Services);
        var clients = Factory.Services.GetRequiredService<IClientInfoManager>();
        var registered = await clients.TryFindRegisteredClientAsync(tenant, registration.ClientId);
        Assert.NotNull(registered);
        Assert.True(await clients.TryUpdateClientAsync(
            tenant,
            registered,
            registered with { ClientInfo = registered.ClientInfo with { SecurityProfile = hostHeldProfile } }));

        var updated = NewClientMetadata("held-by-the-host");
        updated[RequestMembers.ClientId] = registration.ClientId;
        updated[RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretBasic;
        var update = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        update.Content = JsonContent.Create(updated);
        var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.BadRequest)
        {
            Assert.Equal(
                ErrorCodes.InvalidClientMetadata,
                (await ReadJsonAsync(response))[ErrorMember]!.GetValue<string>());
        }

        var stored = await clients.TryFindRegisteredClientAsync(tenant, registration.ClientId);
        Assert.Equal(hostHeldProfile, stored?.ClientInfo.SecurityProfile);
    }

    [Fact]
    public async Task A_conforming_update_keeps_the_profile_the_host_holds_the_client_to()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = new JsonObject
        {
            [RequestMembers.ClientName] = "held-to-fapi",
            [RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback"),
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
            [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
            [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RequestMembers.TokenEndpointAuthSigningAlg] = SigningAlgorithms.PS256,
            [RequestMembers.JwksUri] = "https://client.example.com/jwks",
            [RequestMembers.DpopBoundAccessTokens] = true,
            [RequestMembers.IdTokenSignedResponseAlg] = SigningAlgorithms.PS256,
            [RequestMembers.AuthorizationSignedResponseAlg] = SigningAlgorithms.PS256,
        };
        var registered = await RegisterClientAsync(client, discovery, metadata);
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var tenant = TestTenant.Of(Factory.Services);
        var clients = Factory.Services.GetRequiredService<IClientInfoManager>();
        var stored = await clients.TryFindRegisteredClientAsync(tenant, clientId);
        Assert.NotNull(stored);
        Assert.True(await clients.TryUpdateClientAsync(
            tenant,
            stored,
            stored with { ClientInfo = stored.ClientInfo with { SecurityProfile = ClientSecurityProfile.Fapi2 } }));

        var updated = metadata.DeepClone().AsObject();
        updated[RequestMembers.ClientId] = clientId;
        updated[RequestMembers.ClientName] = "held-to-fapi-renamed";
        var update = Request(
            HttpMethod.Put,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        update.Content = JsonContent.Create(updated);
        var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode == HttpStatusCode.OK,
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var after = await clients.TryFindRegisteredClientAsync(tenant, clientId);
        Assert.Equal("held-to-fapi-renamed", after?.ClientInfo.ClientName);
        Assert.Equal(ClientSecurityProfile.Fapi2, after?.ClientInfo.SecurityProfile);
    }

    [Fact]
    public async Task One_clients_token_does_not_open_anothers_registration()
    {
        // The attacker is just another registrant on the same open endpoint
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var victim = await RegisterAsync(client, discovery, "victim");
        var attacker = await RegisterAsync(client, discovery, "attacker");

        var response = await client.SendAsync(
            Request(HttpMethod.Get, victim.ConfigurationUri, attacker.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden,
            $"another client's token must not read this registration, got {(int)response.StatusCode}");
    }

    [Fact]
    public async Task A_registration_cannot_be_read_without_a_token()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "unauthenticated-read");

        var response = await client.SendAsync(
            Request(HttpMethod.Get, registration.ConfigurationUri, accessToken: null),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_update_changes_what_a_later_read_returns()
    {
        // Read back afresh: a handler echoing the submitted metadata without storing it would pass otherwise
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "before-update");

        var updated = NewClientMetadata("after-update");
        updated[RequestMembers.ClientId] = registration.ClientId;

        var update = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        update.Content = JsonContent.Create(updated);
        var updateResponse = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);

        // RFC 7592 lets the update issue a new registration access token, and this server does,
        // so the read uses the token the response carries
        var updateBody = await ReadJsonAsync(updateResponse);
        var currentToken = updateBody[ResponseMembers.RegistrationAccessToken]?.GetValue<string>()
                           ?? registration.AccessToken;

        var read = await client.SendAsync(
            Request(HttpMethod.Get, registration.ConfigurationUri, currentToken),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Equal("after-update", (await ReadJsonAsync(read))[ResponseMembers.ClientName]!.GetValue<string>());
    }

    [Fact]
    public async Task An_update_rotates_the_registration_access_token()
    {
        // RFC 7592 section 2.2 permits a new token in the update response. The old one stops working,
        // so a client ignoring the body locks itself out of its registration.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "rotating");

        var updated = NewClientMetadata("rotating");
        updated[RequestMembers.ClientId] = registration.ClientId;

        var update = Request(HttpMethod.Put, registration.ConfigurationUri, registration.AccessToken);
        update.Content = JsonContent.Create(updated);
        var updateBody = await ReadJsonAsync(
            await client.SendAsync(update, TestContext.Current.CancellationToken));

        var rotated = updateBody[ResponseMembers.RegistrationAccessToken]!.GetValue<string>();
        Assert.NotEqual(registration.AccessToken, rotated);

        var withSupersededToken = await client.SendAsync(
            Request(HttpMethod.Get, registration.ConfigurationUri, registration.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.NotEqual(HttpStatusCode.OK, withSupersededToken.StatusCode);
    }

    [Fact]
    public async Task One_clients_token_cannot_rewrite_anothers_registration()
    {
        // The write side of the same boundary, and the more damaging one: a redirect URI is where the
        // authorization code is delivered, so rewriting another client's registration redirects its sign-ins.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var victim = await RegisterAsync(client, discovery, "write-victim");
        var attacker = await RegisterAsync(client, discovery, "write-attacker");

        var hijacked = NewClientMetadata("write-victim");
        hijacked[RequestMembers.ClientId] = victim.ClientId;
        hijacked[RequestMembers.RedirectUris] = new JsonArray("https://attacker.example.com/callback");

        var update = Request(HttpMethod.Put, victim.ConfigurationUri, attacker.AccessToken);
        update.Content = JsonContent.Create(hijacked);
        var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden,
            $"another client's token must not rewrite this registration, got {(int)response.StatusCode}");

        // And it really did not take effect, which is the half a status code alone does not prove.
        var read = await client.SendAsync(
            Request(HttpMethod.Get, victim.ConfigurationUri, victim.AccessToken),
            TestContext.Current.CancellationToken);

        var redirectUris = (await ReadJsonAsync(read))[ResponseMembers.RedirectUris]!.AsArray();
        Assert.DoesNotContain(
            redirectUris,
            uri => uri!.GetValue<string>().Contains("attacker.example.com", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_deleted_registration_is_gone_and_its_token_stops_working()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery, "to-be-deleted");

        var deletion = await client.SendAsync(
            Request(HttpMethod.Delete, registration.ConfigurationUri, registration.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NoContent, deletion.StatusCode);

        // Deleting a client that still answers reads afterwards would leave its secret retrievable by whoever
        // holds the token, which is exactly what deletion is asked for after a compromise.
        var readAfterDeletion = await client.SendAsync(
            Request(HttpMethod.Get, registration.ConfigurationUri, registration.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.NotEqual(HttpStatusCode.OK, readAfterDeletion.StatusCode);
    }

    [Fact]
    public async Task One_clients_token_cannot_delete_anothers_registration()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var victim = await RegisterAsync(client, discovery, "delete-victim");
        var attacker = await RegisterAsync(client, discovery, "delete-attacker");

        var response = await client.SendAsync(
            Request(HttpMethod.Delete, victim.ConfigurationUri, attacker.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden,
            $"another client's token must not delete this registration, got {(int)response.StatusCode}");

        var stillThere = await client.SendAsync(
            Request(HttpMethod.Get, victim.ConfigurationUri, victim.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, stillThere.StatusCode);
    }
}
