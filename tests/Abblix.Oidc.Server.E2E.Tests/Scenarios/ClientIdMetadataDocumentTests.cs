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
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientIdMetadataDocuments;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Clients identified by the URL of their metadata document (draft-ietf-oauth-client-id-metadata-document)
public partial class ClientIdMetadataDocumentTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "https://client.example.com/oauth/metadata.json";

    private readonly MetadataDocumentOrigin _origin = new();

    private WebApplicationFactory<Program> CreateHost(
        Action<OidcOptions>? configure = null,
        Action<IServiceCollection>? configureServices = null)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            configureServices?.Invoke(services);
            new Registered(services).AddClientIdMetadataDocuments();

            // The client's own web server, standing behind the published transport in place of the network
            services.AddHttpClient(ClientIdMetadataDocumentTransport.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => _origin);

            if (configure is not null)
                services.PostConfigure(configure);
        }));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static JsonObject PublicClientDocument() => new()
    {
        [RegistrationMembers.ClientId] = ClientId,
        [RegistrationMembers.ClientName] = "Metadata Document Client",
        [RegistrationMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
        [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RegistrationMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.None,
    };

    private void Serve(JsonObject document) => _origin.Serve(ClientId, document.ToJsonString());

    [Theory]
    [InlineData("/.well-known/openid-configuration")]
    [InlineData("/.well-known/oauth-authorization-server")]
    public async Task TheDiscoveryDocument_AdvertisesTheFeature_OnlyWhereTheHostTurnedItOn(string path)
    {
        await using var host = CreateHost();

        var on = JsonNode.Parse(await CreateClientFor(host).GetStringAsync(path, TestContext.Current.CancellationToken))!;
        var off = JsonNode.Parse(await CreateClient().GetStringAsync(path, TestContext.Current.CancellationToken))!;

        Assert.True(on[ConfigurationResponse.Parameters.ClientIdMetadataDocumentSupported]!.GetValue<bool>());
        Assert.False(off.AsObject().ContainsKey(ConfigurationResponse.Parameters.ClientIdMetadataDocumentSupported));
    }

    [Fact]
    public async Task APublicClient_IsIssuedTokensUnderItsUrl_WithOneFetchOfItsDocument()
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, CodeExchange(code, verifier));

        var accessToken = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal(ClientId, accessToken[IanaClaimTypes.ClientId]!.GetValue<string>());
        Assert.Equal(1, _origin.RequestsTo(ClientId));
        Assert.Contains(
            _origin.Requests,
            request => request.Headers.Accept.Contains(new MediaTypeWithQualityHeaderValue("application/json")));
    }

    // Any URL may name itself a client, so its authorization error is answered by the server; a prefix
    // list is the host's own assessment of the URLs, under which the client is trusted and redirected.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AClientFromItsDocument_IsTrustedOnlyUnderAPrefixList(bool listed)
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost(
            listed ? options => options.ClientIdMetadataDocuments = options.ClientIdMetadataDocuments with { AllowedClientIdPrefixes = ["https://client.example.com/"] } : null,
            services => services.Replace(ServiceDescriptor.Singleton<IRedirectUriTrustPolicy, RedirectUriTrustPolicy>()));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.CodeChallengeMethod] = "S384";

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        var location = response.Headers.Location?.OriginalString;
        if (listed)
        {
            Assert.StartsWith(TestConstants.RedirectUri, location);
        }
        else
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(location);
        }
    }

    // Section 4.2: the redirect URL MUST exactly match a registered one, and the document registers them.
    [Fact]
    public async Task ARedirectUriTheDocumentDoesNotList_IsRefused()
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = "https://client.example.com/other";

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    // Section 6.1: an unretrieved or invalid document MUST NOT redirect the user agent, and
    // sections 5 and 6 abort the authorization request with invalid_client.
    [Theory]
    [InlineData(Unavailable.NotFound)]
    [InlineData(Unavailable.AnotherClientId)]
    [InlineData(Unavailable.SharedSecret)]
    [InlineData(Unavailable.NotAllowed)]
    public async Task AClientWhoseDocumentIsRefused_IsAnInvalidClient_WithoutARedirect(Unavailable why)
    {
        var (allowedPrefixes, fetched) = Arrange(why);
        await using var host = CreateHost(allowedPrefixes is null
            ? null
            : options => options.ClientIdMetadataDocuments = options.ClientIdMetadataDocuments with { AllowedClientIdPrefixes = allowedPrefixes });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge)),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
        // One refused before any fetch reaches nothing
        Assert.Equal(fetched, _origin.RequestsTo(ClientId) > 0);
    }

    private (string[]? AllowedPrefixes, bool Fetched) Arrange(Unavailable why)
    {
        var document = PublicClientDocument();
        switch (why)
        {
            case Unavailable.NotFound:
                return (null, true);

            case Unavailable.AnotherClientId:
                document[RegistrationMembers.ClientId] = "https://client.example.com/oauth/other.json";
                Serve(document);
                return (null, true);

            case Unavailable.SharedSecret:
                document[RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretBasic;
                Serve(document);
                return (null, true);

            case Unavailable.NotAllowed:
                Serve(document);
                return (["https://trusted.example.com/"], false);

            default:
                throw new ArgumentOutOfRangeException(nameof(why), why, null);
        }
    }

    public enum Unavailable
    {
        NotFound,
        AnotherClientId,
        SharedSecret,
        NotAllowed,
    }

    // Section 10.7: a javascript: redirect URI would have the server post its answer, an error to a
    // request without a session included, into script running in its own origin.
    [Fact]
    public async Task ADocumentRedirectingToScript_IsAnInvalidClient_AndNoFormIsRendered()
    {
        const string script = "javascript:alert(document.domain)//x";
        var document = PublicClientDocument();
        document[RegistrationMembers.RedirectUris] = new JsonArray(script);
        Serve(document);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = script;
        parameters[AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.FormPost;
        parameters[AuthorizationRequest.Parameters.Prompt] = Prompts.None;

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheOfflineAccessADocumentStates_IsHeldToTheHostsLimit(bool granted)
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.OfflineAccess] = "allowed";
        Serve(document);
        await using var host = CreateHost(granted
            ? options => options.NewClientOptions = options.NewClientOptions with { OfflineAccess = OfflineAccess.Allowed }
            : null);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge)),
            TestContext.Current.CancellationToken);

        Assert.Equal(granted, response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther);
    }

    // RFC 9700 section 2.1.1: "Public clients MUST use PKCE", so a document cannot turn it off.
    [Fact]
    public async Task ADocumentTurningPkceOff_StillHasToUseIt()
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.PkceRequired] = false;
        Serve(document);
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeFlowParameters(ClientId, GeneratePkcePair().Challenge);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallenge);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallengeMethod);

        Assert.Equal(ErrorCodes.InvalidRequest, await AuthorizeAndExtractErrorAsync(client, discovery, parameters));
    }

    // RFC 6749 section 4.4: client_credentials is for confidential clients only, and a document is anybody's.
    [Fact]
    public async Task ADocumentAskingForClientCredentials_GetsNoToken()
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials);
        document[RegistrationMembers.ResponseTypes] = new JsonArray();
        document.Remove(RegistrationMembers.RedirectUris);
        Serve(document);
        await using var host = CreateHost(options => options.ClientIdMetadataDocuments =
            options.ClientIdMetadataDocuments with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials],
            });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = ClientId,
            [TokenRequest.Parameters.Scope] = TestConstants.ApiScope,
            [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
        });

        // OAuth 2.1 section 3.2.4: a client authenticating without HTTP Basic, and not registered for it, is owed no
        // challenge, so the endpoint answers invalid_client with its own status
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // Section 6.1: at the token endpoint the server MUST return an invalid_client error.
    [Fact]
    public async Task AClientWithoutADocument_IsAnInvalidClientAtTheTokenEndpoint()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, CodeExchange("code", GeneratePkcePair().Verifier));

        // OAuth 2.1 section 3.2.4: a client authenticating without HTTP Basic, and not registered for it, is owed no
        // challenge, so the endpoint answers invalid_client with its own status
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // Section 5: a client determined to authenticate with none that presents client authentication
    // MUST be rejected with invalid_client.
    [Fact]
    public async Task APublicClientPresentingASecret_IsAnInvalidClient()
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(CodeExchange(code, verifier)),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(ClientId)}:secret")));
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // Section 5: a client declaring private_key_jwt is held to it, with a key from its metadata document.
    [Fact]
    public async Task AClientDeclaringPrivateKeyJwt_AuthenticatesWithTheKeyItsDocumentPublishes()
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var document = PublicClientDocument();
        document.Remove(RegistrationMembers.TokenEndpointAuthMethod);
        document[RegistrationMembers.TokenEndpointAuthMethodsSupported] =
            new JsonArray(ClientAuthenticationMethods.None, ClientAuthenticationMethods.PrivateKeyJwt);
        document[RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(
            new JsonWebKeySet([key.Sanitize(includePrivateKeys: false)]));
        Serve(document);

        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));

        // Without the assertion the client is refused, since it is no longer a public one
        using var unauthenticated = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, CodeExchange(code, verifier));
        Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(unauthenticated));

        var code2 = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));
        var form = CodeExchange(code2, verifier);
        form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        form[ClientRequest.Parameters.ClientAssertion] =
            await ClientSecretJwtAssertion.IssueWithKeyAsync(ClientId, key, discovery.Issuer.OriginalString);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, form);
        Assert.NotNull(tokens[TokenResponse.Parameters.AccessToken]);
    }

    // Section 10.7: URLs in a document resolving to special-use addresses (RFC 6890) MUST NOT be fetched,
    // so a NAT64 answer is refused although it carries a public address.
    [Theory]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("64:ff9b::808:808", false)]
    public async Task ADocumentsKeySet_IsFetchedOnlyFromAnAddressNoSpecialPurposeBlockHolds(string resolved, bool authenticated)
    {
        const string jwksUri = "https://keys.client.example.com/jwks.json";
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var document = PublicClientDocument();
        document[RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt;
        document[RegistrationMembers.JwksUri] = jwksUri;
        Serve(document);
        _origin.Serve(jwksUri, JsonSerializer.Serialize(new JsonWebKeySet([key.Sanitize(includePrivateKeys: false)])));

        // The server's own SSRF validation over the key set fetch, with the name answering as the row says
        await using var host = CreateHost(configureServices: services => services
            .AddHttpClient(SecureFetchTransport.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(serviceProvider =>
            {
                var guard = new SsrfValidatingHttpMessageHandler(
                    serviceProvider.GetRequiredService<IOptions<SecureHttpFetchOptions>>(),
                    serviceProvider.GetRequiredService<ISecureUriValidator>(),
                    (_, _) => Task.FromResult(new[] { IPAddress.Parse(resolved) }));
                guard.InnerHandler!.Dispose();
                guard.InnerHandler = _origin;
                return guard;
            }));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));
        var form = CodeExchange(code, verifier);
        form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        form[ClientRequest.Parameters.ClientAssertion] =
            await ClientSecretJwtAssertion.IssueWithKeyAsync(ClientId, key, discovery.Issuer.OriginalString);

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form);

        Assert.Equal(authenticated, response.IsSuccessStatusCode);
        Assert.Equal(authenticated, _origin.RequestsTo(jwksUri) > 0);
    }

    // Section 10.7 covers the sector identifier too: it is fetched as the document is judged,
    // so a refused address leaves the client unknown.
    [Theory]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("64:ff9b::808:808", false)]
    public async Task ADocumentsSectorIdentifier_IsFetchedOnlyFromAnAddressNoSpecialPurposeBlockHolds(
        string resolved,
        bool accepted)
    {
        const string sectorUri = "https://sector.client.example.com/redirects.json";
        var document = PublicClientDocument();
        document[RegistrationMembers.SubjectType] = SubjectTypes.Pairwise;
        document[RegistrationMembers.SectorIdentifierUri] = sectorUri;
        Serve(document);
        _origin.Serve(sectorUri, new JsonArray(TestConstants.RedirectUri).ToJsonString());

        // The server's own SSRF validation over the sector identifier fetch, with the name answering as the row says
        await using var host = CreateHost(configureServices: services =>
        {
            services.PostConfigure<TestTenantSettings>(tenant =>
                tenant.PairwiseSubject = new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
            services.AddHttpClient(SecureFetchTransport.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(serviceProvider =>
                {
                    var guard = new SsrfValidatingHttpMessageHandler(
                        serviceProvider.GetRequiredService<IOptions<SecureHttpFetchOptions>>(),
                        serviceProvider.GetRequiredService<ISecureUriValidator>(),
                        (_, _) => Task.FromResult(new[] { IPAddress.Parse(resolved) }));
                    guard.InnerHandler!.Dispose();
                    guard.InnerHandler = _origin;
                    return guard;
                });
        });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge)),
            TestContext.Current.CancellationToken);

        Assert.Equal(accepted, response.StatusCode != HttpStatusCode.BadRequest);
        if (!accepted)
            Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
        Assert.Equal(accepted, _origin.RequestsTo(sectorUri) > 0);
    }

    // A document is judged by the rules a registration is: a pairwise client with a grant that names an end user and has
    // no redirect is known only by a key it publishes on a host of its sector
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, null, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "https://keys.elsewhere.example.net/jwks", false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, "https://client.example.com/jwks", true)]
    public async Task ADocumentWithTheDeviceGrantAndPairwiseSubjects_IsKnownOnlyByKeysWithinItsSector(
        string method, string? jwksUri, bool resolves)
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.SubjectType] = SubjectTypes.Pairwise;
        document[RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization);
        document[RegistrationMembers.TokenEndpointAuthMethod] = method;
        if (jwksUri is not null)
            document[RegistrationMembers.JwksUri] = jwksUri;

        Serve(document);
        await using var host = CreateHost(
            options => options.ClientIdMetadataDocuments = options.ClientIdMetadataDocuments with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.DeviceAuthorization],
            },
            services => services.PostConfigure<TestTenantSettings>(tenant =>
                tenant.PairwiseSubject = new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) }));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge)),
            TestContext.Current.CancellationToken);

        Assert.Equal(resolves, response.StatusCode != HttpStatusCode.BadRequest);
        if (!resolves)
            Assert.Equal(ErrorCodes.InvalidClient, await ErrorResponseReader.ErrorCodeOf(response));
    }

    // A ping or push notification cannot be held to section 10.7, so the mode and endpoint go with the
    // grant: a client authenticating with none that kept a mode would fail the registration checks.
    [Theory]
    [InlineData("ping")]
    [InlineData("push")]
    public async Task ADocumentAskingForBackchannelNotifications_ResolvesWithoutThem(string mode)
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.BackChannelTokenDeliveryMode] = mode;
        document[RegistrationMembers.BackChannelClientNotificationEndpoint] = "https://client.example.com/ciba";
        Serve(document);

        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, CodeExchange(code, verifier));
        Assert.NotNull(tokens[TokenResponse.Parameters.AccessToken]);
    }

    // CIBA Core 1.0 sections 7.1 and 10.1 require client authentication, so a public client loses
    // the grant and the mode: keeping the mode would fail the registration checks.
    [Fact]
    public async Task APublicDocumentPollingForBackchannelTokens_ResolvesWithoutTheFlow()
    {
        var document = PublicClientDocument();
        document[RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.Ciba);
        document[RegistrationMembers.BackChannelTokenDeliveryMode] = "poll";
        Serve(document);

        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(ClientId, challenge));

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, CodeExchange(code, verifier));
        Assert.NotNull(tokens[TokenResponse.Parameters.AccessToken]);
    }

    // Section 9.1: generated client_ids SHOULD NOT start with https://, so where registrants may
    // propose one, no spelling of a document's URL can be taken.
    [Theory]
    [InlineData(ClientId)]
    [InlineData("HTTPS://client.example.com/oauth/metadata.json")]
    [InlineData("Https://client.example.com/oauth/metadata.json")]
    [InlineData(" https://client.example.com/oauth/metadata.json")]
    [InlineData("https://client.example.com/oauth/metadata.json ")]
    public async Task ARegistrationNamingAClientIdentifierUrl_IsRefused(string clientId)
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost(AcceptingProposedClientIds);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = PublicClientDocument();
        metadata[RegistrationMembers.ClientId] = clientId;
        metadata[RegistrationMembers.RedirectUris] = new JsonArray("https://other.example.com/cb");

        using var response = await client.PostAsync(
            discovery.RegistrationEndpoint,
            new StringContent(metadata.ToJsonString(), Encoding.UTF8, "application/json"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, await ErrorResponseReader.ErrorCodeOf(response));
        Assert.Equal(0, _origin.RequestsTo(ClientId));

        var code = await AuthorizeAndExtractCodeAsync(
            client, discovery, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge));
        Assert.NotEmpty(code);
    }

    [Fact]
    public async Task ARegistrationNamingAClientIdentifierUrl_IsGivenAnIdentifierOfTheServers()
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = PublicClientDocument();
        metadata[RegistrationMembers.RedirectUris] = new JsonArray("https://other.example.com/cb");

        var registered = await RegisterClientAsync(client, discovery, metadata);

        Assert.NotEqual(ClientId, registered[RegistrationMembers.ClientId]!.GetValue<string>());
        Assert.Equal(0, _origin.RequestsTo(ClientId));
        var code = await AuthorizeAndExtractCodeAsync(
            client, discovery, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge));
        Assert.NotEmpty(code);
    }

    private static void AcceptingProposedClientIds(OidcOptions options)
        => options.NewClientOptions = options.NewClientOptions with { AcceptProposedClientId = true };

    // Section 3 compares Client Identifier URLs "using simple string comparison",
    // so a stored registration under another spelling is not the client the URL names.
    [Fact]
    public async Task ARegistrationUnderAnotherSpellingOfTheUrl_IsNotTheClientItNames()
    {
        Serve(PublicClientDocument());
        await using var host = CreateHost();
        var registered = new ClientInfo("HTTPS://client.example.com/oauth/metadata.json")
        {
            RedirectUris = [new Uri("https://other.example.com/cb")],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };
        using (TestTenant.Enter(host.Services))
        {
            Assert.True(await host.Services.GetRequiredService<IClientInfoManager>()
                .TryAddClientAsync(TestTenant.Of(host.Services), new RegisteredClient(registered, "jti")));
        }

        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var code = await AuthorizeAndExtractCodeAsync(
            client, discovery, CodeFlowParameters(ClientId, GeneratePkcePair().Challenge));

        Assert.NotEmpty(code);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    private static Dictionary<string, string> CodeExchange(string code, string verifier) => new()
    {
        [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
        [TokenRequest.Parameters.Code] = code,
        [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        [TokenRequest.Parameters.CodeVerifier] = verifier,
        [ClientRequest.Parameters.ClientId] = ClientId,
    };

    // Lets a test register features after the host's own registrations.
    private sealed class Registered(IServiceCollection services) : IOidcServerBuilder
    {
        public IServiceCollection Services => services;
    }
}
