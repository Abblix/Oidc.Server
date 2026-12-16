// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using Abblix.Oidc;
using System.Security.Cryptography;
using System.Text;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.TestHost.TestStubs;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.NoneFlow;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.MinimalApi.E2E.TestHost.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection.Extensions;

// Loaded before anything reads the license. It names only the test issuers, with issuer_limit=2, so it cannot
// be lifted into a production host: an issuer it does not name throws at startup.
await LoadEmbeddedTestLicenseAsync();

var builder = WebApplication.CreateBuilder(args);

// The grant-bearing features - device authorization, CIBA, token exchange - MUST be registered BEFORE
// AddOidcServices, or their grant handlers land beside the composite and the token endpoint misresolves them.
builder.Services.AddDeviceAuthorization();
builder.Services.AddBackChannelAuthentication();
builder.Services.AddTokenExchangeGrant();
builder.Services.AddRevocation();
builder.Services.AddIntrospection();
builder.Services.AddCheckSession();
builder.Services.AddDynamicClientRegistration();

// Each logout channel is the host's own choice. This host serves both, because the suite drives both.
builder.Services.AddFrontChannelLogout();
builder.Services.AddBackChannelLogout();

builder.Services.AddOidcServices((options, services) =>
{
    // The host serves one tenant at the issuer, built from settings a test may change for its own host.
    options.Tenants.Add(services.GetRequiredService<IOptions<TestTenantSettings>>().Value.ToTenant());

    // RFC 8628 device flow settings. These are nullable with no DI default; the device endpoint throws
    // (HTTP 500) unless the host supplies them. VerificationUri must be https; DeviceCodeLength >= 16.
    options.DeviceAuthorization = new DeviceAuthorizationOptions
    {
        VerificationUri = new Uri($"{TestConstants.Issuer}/device"),
        CodeLifetime = TimeSpan.FromMinutes(15),
        PollingInterval = TimeSpan.FromSeconds(5),
        DeviceCodeLength = 32,
        UserCodeLength = 8,
    };

    // What a dynamically registered client may reach is the host's grant rather than the client's choice
    options.NewClientOptions = new NewClientOptions
    {
        AllowedResources = [new Uri(TestConstants.ApiResource)],
        TokenExchangeAudiences = [TestConstants.ExchangeAudience],
    };
});

builder.Services.AddOptions<TestTenantSettings>().Configure(tenant =>
{
    tenant.Issuer = TestConstants.IssuerUri;
    // Every interaction destination, each distinct, so a test can tell which was chosen; an unconfigured one
    // makes the response formatter throw instead of redirecting.
    tenant.LoginUri = new Uri("/login", UriKind.Relative);
    tenant.ConsentUri = new Uri("/consent", UriKind.Relative);
    tenant.AccountSelectionUri = new Uri("/select-account", UriKind.Relative);
    tenant.RegistrationUri = new Uri("/register", UriKind.Relative);
    tenant.SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)];
    // The host serves dynamic client registration, which needs the key a registered client's secret is kept
    // encrypted with
    tenant.ClientSecretEncryption = new ClientSecretEncryptionSettings
    {
        Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
    };
    var secret = new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)) };
    var redirect = new Uri(TestConstants.RedirectUri, UriKind.Absolute);

    tenant.Clients =
    [
        Mint(TestConstants.ConfidentialClientId, secret, redirect, [TestConstants.PaymentInitiationType], idTokenRar: false),
        Mint(TestConstants.IdTokenRarClientId, secret, redirect, [TestConstants.PaymentInitiationType], idTokenRar: true),
        Mint(TestConstants.EmptyAllowlistClientId, secret, redirect, [], idTokenRar: false),
        // Doubles as the protected resource in the introspection scenarios: RFC 7662 section 4 has such a
        // caller "specifically authorized to call the introspection endpoint", which is what this permission is.
        Mint(TestConstants.UnrestrictedClientId, secret, redirect, allowlist: null, idTokenRar: false) with
        {
            AllowCrossClientIntrospection = true,
        },
        // RFC 9449 mandatory-binding client: token endpoint rejects any request without a valid proof.
        Mint(TestConstants.DPoPRequiredClientId, secret, redirect, allowlist: null, idTokenRar: false, requireDPoP: true),
        // RFC 9449 opportunistic-binding client: proof optional; when present, AS binds the issued token.
        Mint(TestConstants.DPoPOpportunisticClientId, secret, redirect, allowlist: null, idTokenRar: false, requireDPoP: false),
        // RFC 9449 section 5 public client: same-key MUST be presented on refresh.
        Mint(TestConstants.DPoPPublicClientId, secret, redirect, allowlist: null, idTokenRar: false, requireDPoP: false, isPublic: true),
        // Its access tokens each name one resource, so a token request names the one of its grant it is for
        Mint(TestConstants.SingleResourceClientId, secret, redirect, allowlist: null, idTokenRar: false) with
        {
            SingleResourceAccessTokens = true,
        },
        Mint(TestConstants.DefaultScopeCodeClientId, secret, redirect, allowlist: null, idTokenRar: false) with
        {
            DefaultScope = [TestConstants.ApiScope],
            OfflineAccess = OfflineAccess.ConsentRequired,
        },

        // The RFC 8707 resource indicator client, with no redirect URI or PKCE (RFC 6749 section 4.4). Its
        // form POST is the path the generated TokenRequest and ClientRequest BindAsync must drive.
        new ClientInfo(TestConstants.ClientCredentialsClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
        },
        // The raw value is kept because client_secret_jwt verifies the assertion with the secret itself
        new ClientInfo(TestConstants.ClientSecretJwtClientId)
        {
            ClientSecrets = [new ClientSecret { Value = TestConstants.ClientSecretJwtSecret }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            AllowedGrantTypes = [GrantTypes.ClientCredentials, GrantTypes.AuthorizationCode],
            PkceRequired = true,
            RedirectUris = [redirect],
        },
        new ClientInfo(TestConstants.PushedAuthorizationRequestAudienceClientId)
        {
            ClientSecrets = [new ClientSecret { Value = TestConstants.ClientSecretJwtSecret }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            AllowedGrantTypes = [GrantTypes.AuthorizationCode],
            PkceRequired = true,
            RedirectUris = [redirect],
            ClientAssertionAudiences =
                ClientAssertionAudiences.Issuer | ClientAssertionAudiences.PushedAuthorizationRequestEndpoint,
        },
        new ClientInfo(TestConstants.DefaultScopeClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            AllowedScopes = [Scopes.Profile],
            DefaultScope = [Scopes.Profile],
        },
        new ClientInfo(TestConstants.ScopeRequiredClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            AllowedScopes = [Scopes.Profile],
            DefaultScope = [Scopes.Profile],
            RequireScope = true,
        },
        new ClientInfo(TestConstants.AllowedResourceClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            AllowedResources = [new Uri(TestConstants.ApiResource)],
        },
        new ClientInfo(TestConstants.DefaultResourceScopeClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.ClientCredentials, GrantTypes.DeviceAuthorization],
            AllowedScopes = [TestConstants.ApiScope, Scopes.Profile],
            DefaultScope = [TestConstants.ApiScope],
        },
        new ClientInfo(TestConstants.ClientSecretBasicClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
        },

        // The none response type (OAuth 2.0 Multiple Response Type Encoding Practices section 4) returns no
        // code or token, so this client carries no grant type and requires no PKCE.
        new ClientInfo(TestConstants.NoneResponseTypeClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            RedirectUris = [redirect],
            AllowedResponseTypes = [[ResponseTypes.None]],
            PkceRequired = false,
        },

        // Opts in to the response mode allow-list, pinned to form_post, so query, fragment and an omitted
        // response_mode are rejected.
        new ClientInfo(TestConstants.ResponseModePinnedClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            RedirectUris = [redirect],
            AllowedGrantTypes = [GrantTypes.AuthorizationCode],
            PkceRequired = true,
            AllowedResponseModes = [ResponseModes.FormPost],
        },
    ];

    // Two registered RFC 8707 resource indicators, one scope each. The AS only mints audience-restricted
    // tokens for a resource it knows; an unregistered target is rejected with invalid_target.
    tenant.Resources =
    [
        new ResourceDefinition(new Uri(TestConstants.ApiResource), new ScopeDefinition(TestConstants.ApiScope)),
        new ResourceDefinition(
            new Uri(TestConstants.OtherApiResource),
            new ScopeDefinition(TestConstants.OtherApiScope)),
    ];

    return;

    static ClientInfo Mint(
        string id,
        ClientSecret secret,
        Uri redirect,
        string[]? allowlist,
        bool idTokenRar,
        bool requireDPoP = false,
        bool isPublic = false) => new(id)
    {
        ClientSecrets = isPublic ? [] : [secret],
        TokenEndpointAuthMethod = isPublic
            ? ClientAuthenticationMethods.None
            : ClientAuthenticationMethods.ClientSecretPost,
        // DeviceAuthorization is admitted so the device-authorization endpoint test can drive a real
        // RFC 8628 request through the generated DeviceAuthorizationRequest binding.
        AllowedGrantTypes =
        [
            GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.TokenExchange,
            GrantTypes.DeviceAuthorization,
        ],
        PkceRequired = true,
        RedirectUris = [redirect],
        // A registered post-logout redirect URI, so RP-initiated logout can redirect to it deterministically.
        PostLogoutRedirectUris = [new Uri(MinimalApiTestConstants.PostLogoutRedirectUri, UriKind.Absolute)],
        AuthorizationDetailsTypes = allowlist,
        ForceAuthorizationDetailsInIdentityToken = idTokenRar,
        // The host grants consent on its own, so it states the conditions that let its clients receive offline
        // access without prompt=consent (OpenID Connect Core 1.0, section 11)
        OfflineAccess = OfflineAccess.Allowed,
        RequireDPoP = requireDPoP,
    };
});

builder.Services.AddRichAuthorizationRequests();

// Opt into the OAuth 2.0 none response type (OAuth 2.0 Multiple Response Type Encoding Practices
// section 4) so the none-response-type client can drive the credential-less authorization flow.
builder.Services.EnableNoneFlow();
builder.Services.AddAuthorizationDetailValidator<PaymentInitiationValidator>(TestConstants.PaymentInitiationType);

// Test-mode service replacements: turn the host into a non-interactive OIDC provider that
// auto-authenticates the canonical e2e subject and auto-grants every requested scope.
builder.Services.Replace(ServiceDescriptor.Singleton<IAuthSessionService, AutoAuthSessionService>());
builder.Services.Replace(ServiceDescriptor.Singleton<IUserConsentsProvider, AutoConsentsProvider>());
builder.Services.Replace(ServiceDescriptor.Singleton<IUserClaimsProvider, StaticUserClaimsProvider>());

builder.Services.AddAuthentication().AddCookie();

// Without MVC nothing else registers authorization; AddOidcMinimalApi registers the CORS policy UseCors needs.
builder.Services.AddAuthorization();

// A cache of the host's own is optional, since the server falls back to an in-process one; this host registers one so
// the suite runs over a host-registered cache.
builder.Services.AddDistributedMemoryCache();
builder.Services.AddHttpContextAccessor();

var app = builder.Build();
app.UseMultiTenancy();

// Lift the X-Test-Consent-Override-AuthorizationDetails header into HttpContext.Items before
// the OIDC pipeline reaches AutoConsentsProvider.
app.UseMiddleware<TestConsentOverrideMiddleware>();

app.UseCors();
app.UseAuthorization();

// The Minimal API counterpart of MVC's app.MapOidcControllers(): maps every OIDC endpoint as a route handler.
// The prefix is empty by default; the routing test sets it through configuration to verify MapOidcEndpoints(prefix).
var routePrefix = app.Configuration[TestConstants.RoutePrefixConfigKey] ?? string.Empty;
app.MapOidcEndpoints(routePrefix);

// Probes IOidcEndpointResolver, which needs an ambient request; mapped outside MapOidcEndpoints, so it
// carries none of the OIDC group's conventions.
app.MapGet(TestConstants.EndpointResolverProbePath + "/{endpoint}",
    (string endpoint, IOidcEndpointResolver resolver) =>
        Enum.TryParse<OidcEndpoints>(endpoint, ignoreCase: true, out var requested)
            ? Results.Text(resolver.Resolve(requested)?.AbsoluteUri ?? string.Empty)
            : Results.BadRequest());

await app.RunAsync();

static async Task LoadEmbeddedTestLicenseAsync()
{
    var assembly = typeof(Program).Assembly;
    const string resourceName = "Abblix.Oidc.Server.MinimalApi.E2E.TestHost.Resources.test-license.jwt";
    await using var stream = assembly.GetManifestResourceStream(resourceName)
        ?? throw new InvalidOperationException(
            $"Embedded resource not found: {resourceName}. " +
            $"Available: {string.Join(", ", assembly.GetManifestResourceNames())}");
    using var reader = new StreamReader(stream, Encoding.UTF8);
    var jwt = await reader.ReadToEndAsync();
    await LicenseLoader.LoadAsync(jwt);
}

// Public and in the global namespace, so it completes the Program class the top-level statements generate,
// which WebApplicationFactory<Program> binds to; the private constructor satisfies S1118.
public partial class Program
{
    private Program() { }
}
