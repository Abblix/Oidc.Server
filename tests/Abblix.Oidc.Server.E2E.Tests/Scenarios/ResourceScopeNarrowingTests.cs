// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 6 and RFC 8707 section 2.2: a grant authorized earlier speaks for its resources when a request names
// none, while a grant the request itself authorizes speaks for the ones it names.
public class ResourceScopeNarrowingTests(TestFactory factory) : TestBase(factory)
{
    public const string Code = "code";
    public const string Refresh = "refresh";
    public const string Exchange = "exchange";
    public const string ClientCredentials = "client_credentials";

    public const string ResourceScope = "resource";

    public const string ServerScope = "server";

    public const string BothScopes = "both";

    private const string GrantedScope = $"{Scopes.OpenId} {Scopes.OfflineAccess} {TestConstants.ApiScope}";

    public static TheoryData<string, string, bool> Matrix()
    {
        var rows =
            from grant in new[] { Code, Refresh, Exchange, ClientCredentials }
            from named in new[] { ResourceScope, ServerScope, BothScopes }
            from namesResource in new[] { true, false }
            select (grant, named, namesResource);
        return new TheoryData<string, string, bool>(rows);
    }

    public const string UnknownScope = "unknown";

    // These grants define no scope in their token request, so they are issued their grant whatever it names.
    public static TheoryData<string, bool> IgnoredRows() => new(
        from named in new[] { ResourceScope, ServerScope, BothScopes, UnknownScope }
        from namesResource in new[] { true, false }
        select (named, namesResource));

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task A_token_request_is_issued_the_scope_it_names(string grant, string named, bool namesResource)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var serverScope = grant == ClientCredentials ? Scopes.Profile : Scopes.OpenId;
        var requested = Requested(named, serverScope);

        using var response = await RequestAsync(client, discovery, grant, string.Join(' ', requested), namesResource);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

        if (IsRefused(grant, named, namesResource))
        {
            Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"expected 400, got {(int)response.StatusCode}: {body}");
            Assert.Equal(ErrorCodes.InvalidScope, body[ResponseParameters.Error]?.GetValue<string>());
            return;
        }

        Assert.True(response.StatusCode == HttpStatusCode.OK, $"expected 200, got {(int)response.StatusCode}: {body}");
        AssertIssuedScope(requested, body);
    }

    // Refused as not granted, as a server scope outside the grant is, whether the request names the resource or not.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_refresh_naming_a_resource_scope_outside_its_grant_is_refused(bool namesResource)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var refreshToken = await ObtainRefreshTokenAsync(client, discovery, $"{Scopes.OpenId} {Scopes.OfflineAccess}");

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            RefreshForm(refreshToken, TestConstants.ApiScope, namesResource));

        await AssertInvalidScopeAsync(response);
    }

    // Only the grant's resources judge the scope, not every resource the server knows.
    [Fact]
    public async Task A_refresh_naming_the_scope_of_a_resource_outside_its_grant_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var refreshToken = await ObtainRefreshTokenAsync(client, discovery, GrantedScope);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            RefreshForm(refreshToken, $"{TestConstants.ApiScope} {TestConstants.OtherApiScope}", namesResource: false));

        await AssertInvalidScopeAsync(response);
    }

    [Fact]
    public async Task A_refresh_naming_a_resource_outside_its_grant_with_its_scope_is_refused_for_the_resource()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var refreshToken = await ObtainRefreshTokenAsync(client, discovery, GrantedScope);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [
                new(TokenRequest.Parameters.GrantType, GrantTypes.RefreshToken),
                new(TokenRequest.Parameters.RefreshToken, refreshToken),
                new(TokenRequest.Parameters.Scope, TestConstants.OtherApiScope),
                new(TokenRequest.Parameters.Resource, TestConstants.OtherApiResource),
                new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
                new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
            ]);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"expected 400, got {(int)response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.InvalidTarget, body[ResponseParameters.Error]?.GetValue<string>());
    }

    // A host's own validator may keep a scope from a token request: one a resource declares where it runs last, one the
    // server declares wherever it runs after the scope is read.
    [Theory]
    [InlineData(Code, Scopes.OfflineAccess, false)]
    [InlineData(Code, Scopes.OfflineAccess, true)]
    [InlineData(Code, TestConstants.ApiScope, false)]
    [InlineData(Refresh, Scopes.OfflineAccess, false)]
    [InlineData(Refresh, Scopes.OfflineAccess, true)]
    [InlineData(Refresh, TestConstants.ApiScope, false)]
    public async Task A_scope_a_host_validator_removes_is_not_issued(string grant, string removed, bool early)
    {
        await using var host = HostValidating(Factory, new ScopeRemovingValidator(removed), early);
        var client = ClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await RequestAsync(client, discovery, grant, GrantedScope, namesResource: false);

        AssertIssuedScope(
            [.. GrantedScope.Split(' ').Where(scope => scope != removed)], await AssertAnsweredAsync(response));
    }

    // A host's own validator may as well set the scope a request naming none is issued.
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode, false)]
    [InlineData(GrantTypes.AuthorizationCode, true)]
    [InlineData(GrantTypes.RefreshToken, false)]
    [InlineData(GrantTypes.RefreshToken, true)]
    public async Task A_scope_a_host_validator_sets_limits_a_request_naming_none(string grantType, bool early)
    {
        await using var host = HostValidating(Factory, new ScopeSettingValidator(grantType, Scopes.OpenId), early);
        var client = ClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        KeyValuePair<string, string>[] request;
        switch (grantType)
        {
            case GrantTypes.AuthorizationCode:
                var (code, verifier) = await AuthorizeAsync(client, discovery, GrantedScope);
                request = RedeemForm(code, verifier);
                break;

            case GrantTypes.RefreshToken:
                request =
                [
                    new(TokenRequest.Parameters.GrantType, GrantTypes.RefreshToken),
                    new(TokenRequest.Parameters.RefreshToken, await ObtainRefreshTokenAsync(client, discovery, GrantedScope)),
                    new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
                    new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
                ];
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(grantType), grantType, null);
        }

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, request);

        AssertIssuedScope([Scopes.OpenId], await AssertAnsweredAsync(response));
    }

    // A host's scope manager may answer a name with a definition named otherwise, and the grant holds the latter.
    [Theory]
    [InlineData(Code, "payment:123", true)]
    [InlineData(Refresh, "payment:123", true)]
    [InlineData(Code, "report:123", false)]
    [InlineData(Refresh, "report:123", false)]
    public async Task A_scope_a_host_defines_under_another_name_is_held_to_the_grant_by_that_name(
        string grant, string scope, bool granted)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(
            services => services.Decorate<IScopeManager, ParameterizedScopes>()));
        var client = ClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);

        var (code, verifier) = await AuthorizeAsync(
            client, discovery, $"{Scopes.OpenId} {Scopes.OfflineAccess} payment:123");
        KeyValuePair<string, string>[] request = [.. RedeemForm(code, verifier)];
        if (grant == Refresh)
        {
            var tokens = await ExchangeCodeForTokensAsync(client, discovery, request);
            AssertIssuedScope([Scopes.OpenId, Scopes.OfflineAccess, "payment"], tokens);
            request = RefreshForm(
                tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>(), scope, namesResource: false);
        }
        else
        {
            request = [.. request, new(TokenRequest.Parameters.Scope, scope)];
        }

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, request);

        if (granted)
            AssertIssuedScope(["payment"], await AssertAnsweredAsync(response));
        else
            await AssertInvalidScopeAsync(response);
    }

    // Answers "name:parameter" with the definition of "name".
    private sealed class ParameterizedScopes(IScopeManager inner) : IScopeManager
    {
        public bool TryGet(string scope, [MaybeNullWhen(false)] out ScopeDefinition definition)
        {
            var name = scope.Split(':');
            if (name.Length != 2)
                return inner.TryGet(scope, out definition);

            definition = new ScopeDefinition(name[0]);
            return true;
        }

        public IEnumerator<ScopeDefinition> GetEnumerator() => inner.GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    /// <summary>
    /// A host adding <paramref name="validator"/> right after the scope of a token request is read, or last.
    /// </summary>
    internal static WebApplicationFactory<Program> HostValidating(
        WebApplicationFactory<Program> factory,
        ITokenContextValidator validator,
        bool early)
        => factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            var validators = services.Decompose<ITokenContextValidator>();
            var added = ServiceDescriptor.Singleton(validator);
            if (early)
                validators.AddAfter<ScopeValidator>(added);
            else
                validators.AddLast(added);
        }));

    internal static HttpClient ClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    internal sealed class ScopeSettingValidator(string grantType, string scope) : ITokenContextValidator
    {
        public Task<OidcError?> ValidateAsync(TokenValidationContext context, CancellationToken cancellationToken)
        {
            if (context.Request.GrantType == grantType)
                context.Scope = [new ScopeDefinition(scope)];
            return Task.FromResult<OidcError?>(null);
        }
    }

    private sealed class ScopeRemovingValidator(string removed) : ITokenContextValidator
    {
        public Task<OidcError?> ValidateAsync(TokenValidationContext context, CancellationToken cancellationToken)
        {
            context.Scope = [.. context.Scope.Where(definition => definition.Scope != removed)];
            return Task.FromResult<OidcError?>(null);
        }
    }

    // The refusal must spend neither the code nor the refresh token.
    [Theory]
    [InlineData(Code)]
    [InlineData(Refresh)]
    public async Task A_grant_refused_a_scope_stays_redeemable(string grant)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        KeyValuePair<string, string>[] redeem;
        switch (grant)
        {
            case Code:
                var (code, verifier) = await AuthorizeAsync(client, discovery, GrantedScope);
                redeem = RedeemForm(code, verifier);
                break;

            case Refresh:
                var refreshToken = await ObtainRefreshTokenAsync(client, discovery, GrantedScope);
                redeem =
                [
                    new(TokenRequest.Parameters.GrantType, GrantTypes.RefreshToken),
                    new(TokenRequest.Parameters.RefreshToken, refreshToken),
                    new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
                    new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
                ];
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(grant), grant, null);
        }

        using var refused = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [.. redeem, new(TokenRequest.Parameters.Scope, TestConstants.OtherApiScope)]);
        await AssertInvalidScopeAsync(refused);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, redeem);
        AssertIssuedScope([Scopes.OpenId, Scopes.OfflineAccess, TestConstants.ApiScope], tokens);
    }

    // The refusal has to come before the code is spent.
    [Fact]
    public async Task A_code_refused_a_resource_scope_outside_its_grant_stays_redeemable()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (code, verifier) = await AuthorizeAsync(client, discovery, $"{Scopes.OpenId} {Scopes.OfflineAccess}");

        using var refused = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [
                .. RedeemForm(code, verifier),
                new(TokenRequest.Parameters.Scope, TestConstants.ApiScope),
                new(TokenRequest.Parameters.Resource, TestConstants.ApiResource),
            ]);
        await AssertInvalidScopeAsync(refused);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, RedeemForm(code, verifier));
        AssertIssuedScope([Scopes.OpenId, Scopes.OfflineAccess], tokens);
    }

    internal static string[] Requested(string named, string serverScope) => named switch
    {
        ResourceScope => [TestConstants.ApiScope],
        ServerScope => [serverScope],
        BothScopes => [serverScope, TestConstants.ApiScope],
        UnknownScope => ["not-declared"],
        _ => throw new ArgumentOutOfRangeException(nameof(named), named, null),
    };

    // A grant the request itself authorizes speaks for no resource when none is named, so the resource scope is refused.
    private static bool IsRefused(string grant, string named, bool namesResource) => grant switch
    {
        Code or Refresh => false,
        Exchange or ClientCredentials => !namesResource && named != ServerScope,
        _ => throw new ArgumentOutOfRangeException(nameof(grant), grant, null),
    };

    private static async Task<HttpResponseMessage> RequestAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string grant,
        string scope,
        bool namesResource)
    {
        KeyValuePair<string, string>[] resource = namesResource
            ? [new(TokenRequest.Parameters.Resource, TestConstants.ApiResource)]
            : [];

        switch (grant)
        {
            case Code:
                var (code, verifier) = await AuthorizeAsync(client, discovery, GrantedScope);
                return await FormPostHelpers.PostFormAsync(
                    client,
                    discovery.TokenEndpoint,
                    [.. RedeemForm(code, verifier), new(TokenRequest.Parameters.Scope, scope), .. resource]);

            case Refresh:
                var refreshToken = await ObtainRefreshTokenAsync(client, discovery, GrantedScope);
                return await FormPostHelpers.PostFormAsync(
                    client,
                    discovery.TokenEndpoint,
                    RefreshForm(refreshToken, scope, namesResource));

            case Exchange:
                var subjectToken = await ObtainRefreshTokenAsync(client, discovery, GrantedScope);
                return await FormPostHelpers.PostFormAsync(
                    client,
                    discovery.TokenEndpoint,
                    [
                        new(TokenRequest.Parameters.GrantType, GrantTypes.TokenExchange),
                        new(TokenRequest.Parameters.SubjectToken, subjectToken),
                        new(TokenRequest.Parameters.SubjectTokenType, TokenExchangeTokenTypes.RefreshToken),
                        new(TokenRequest.Parameters.Scope, scope),
                        new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
                        new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
                        .. resource,
                    ]);

            case ClientCredentials:
                return await FormPostHelpers.PostFormAsync(
                    client,
                    discovery.TokenEndpoint,
                    [
                        new(TokenRequest.Parameters.GrantType, GrantTypes.ClientCredentials),
                        new(TokenRequest.Parameters.Scope, scope),
                        new(ClientRequest.Parameters.ClientId, TestConstants.ClientCredentialsClientId),
                        new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
                        .. resource,
                    ]);

            default:
                throw new ArgumentOutOfRangeException(nameof(grant), grant, null);
        }
    }

    private static async Task<string> ObtainRefreshTokenAsync(HttpClient client, DiscoveryDocument discovery, string scope)
    {
        var (code, verifier) = await AuthorizeAsync(client, discovery, scope);
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, RedeemForm(code, verifier));
        return tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
    }

    private static async Task<(string Code, string Verifier)> AuthorizeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string scope)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, challenge);
        parameters[AuthorizationRequest.Parameters.Scope] = scope;
        parameters[AuthorizationRequest.Parameters.Resource] = TestConstants.ApiResource;
        return (await AuthorizeAndExtractCodeAsync(client, discovery, parameters), verifier);
    }

    private static KeyValuePair<string, string>[] RedeemForm(string code, string verifier) =>
    [
        new(TokenRequest.Parameters.GrantType, GrantTypes.AuthorizationCode),
        new(TokenRequest.Parameters.Code, code),
        new(TokenRequest.Parameters.RedirectUri, TestConstants.RedirectUri),
        new(TokenRequest.Parameters.CodeVerifier, verifier),
        new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
        new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
    ];

    private static KeyValuePair<string, string>[] RefreshForm(string refreshToken, string scope, bool namesResource) =>
    [
        new(TokenRequest.Parameters.GrantType, GrantTypes.RefreshToken),
        new(TokenRequest.Parameters.RefreshToken, refreshToken),
        new(TokenRequest.Parameters.Scope, scope),
        new(ClientRequest.Parameters.ClientId, TestConstants.ConfidentialClientId),
        new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
        .. namesResource ? [new KeyValuePair<string, string>(TokenRequest.Parameters.Resource, TestConstants.ApiResource)] : Array.Empty<KeyValuePair<string, string>>(),
    ];

    private static async Task AssertInvalidScopeAsync(HttpResponseMessage response)
    {
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"expected 400, got {(int)response.StatusCode}: {body}");
        Assert.Equal(ErrorCodes.InvalidScope, body[ResponseParameters.Error]?.GetValue<string>());
    }
}
