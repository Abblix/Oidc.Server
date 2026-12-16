// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public partial class ClientIdMetadataDocumentTests
{
    private const string PublicSigningKeys =
        """{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"sig","kid":"1"}]}""";

    // Section 5: the server selects one declared method it supports, here the first one the tenant
    // resolving the client admits; tls_client_auth only where the tenant lists an authority
    [Theory]
    [InlineData(new[] { ClientAuthenticationMethods.TlsClientAuth, ClientAuthenticationMethods.PrivateKeyJwt }, true,
        ClientAuthenticationMethods.TlsClientAuth)]
    [InlineData(new[] { ClientAuthenticationMethods.TlsClientAuth, ClientAuthenticationMethods.PrivateKeyJwt }, false,
        ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(new[] { ClientAuthenticationMethods.PrivateKeyJwt }, false, ClientAuthenticationMethods.PrivateKeyJwt)]
    public async Task TheClient_AuthenticatesWithTheFirstDeclaredMethodTheTenantAdmits(
        string[] declared,
        bool listsAuthority,
        string chosen)
    {
        using var authority = TestCertificateAuthority.Create();
        Serve(DocumentDeclaring(declared));
        await using var host = CreateHost();

        var client = await FindAsync(host, TenantListing("acme", listsAuthority ? authority : null));

        Assert.True(client.TryGetSuccess(out var found), client.ToString());
        Assert.Equal(chosen, found.TokenEndpointAuthMethod);
    }

    [Fact]
    public async Task AClientLeftWithNone_GoesWithoutTheGrantsOfAClientAuthenticatingItself()
    {
        var document = DocumentDeclaring([ClientAuthenticationMethods.TlsClientAuth, ClientAuthenticationMethods.None]);
        document[RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials);
        Serve(document);
        await using var host = CreateHost(options => options.ClientIdMetadataDocuments =
            options.ClientIdMetadataDocuments with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials],
            });

        var client = await FindAsync(host, TenantListing("acme", authority: null));

        Assert.True(client.TryGetSuccess(out var found), client.ToString());
        Assert.Equal(ClientAuthenticationMethods.None, found.TokenEndpointAuthMethod);
        Assert.DoesNotContain(GrantTypes.ClientCredentials, found.EffectiveGrantTypes);
    }

    [Fact]
    public async Task ADocumentClient_UnderOpenRegistration_KeepsTheGrantsItsOptionsName_AndTakesTheNewClientTokenSettings()
    {
        var document = DocumentDeclaring([ClientAuthenticationMethods.PrivateKeyJwt]);
        document[RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials);
        Serve(document);
        var refreshToken = new RefreshTokenOptions { AbsoluteExpiresIn = TimeSpan.FromHours(2), SlidingExpiresIn = null };
        await using var host = CreateHost(options =>
        {
            options.RequireInitialAccessToken = false;
            options.ClientIdMetadataDocuments = options.ClientIdMetadataDocuments with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials],
            };
            options.NewClientOptions = options.NewClientOptions with
            {
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials],
                AccessTokenExpiresIn = TimeSpan.FromSeconds(41),
                SingleResourceAccessTokens = true,
                RefreshToken = refreshToken,
            };
        });

        var client = await FindAsync(host, TenantListing("acme", authority: null));

        Assert.True(client.TryGetSuccess(out var found), client.ToString());
        Assert.Contains(GrantTypes.ClientCredentials, found.EffectiveGrantTypes);
        Assert.Equal(TimeSpan.FromSeconds(41), found.AccessTokenExpiresIn);
        Assert.True(found.SingleResourceAccessTokens);
        Assert.Equal(refreshToken, found.RefreshToken);
    }

    [Fact]
    public async Task ADocumentClient_WithoutGrantTypesNamedForDocuments_GetsOnlyTheSignInGrants()
    {
        var document = DocumentDeclaring([ClientAuthenticationMethods.PrivateKeyJwt]);
        document[RegistrationMembers.GrantTypes] = new JsonArray(
            GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials);
        Serve(document);
        await using var host = CreateHost(options =>
        {
            options.ClientIdMetadataDocuments = options.ClientIdMetadataDocuments with
            {
                AllowedGrantTypes = new ClientIdMetadataDocumentOptions().AllowedGrantTypes,
            };
            options.NewClientOptions = options.NewClientOptions with
            {
                AllowedGrantTypes = new NewClientOptions().AllowedGrantTypes,
            };
        });

        var client = await FindAsync(host, TenantListing("acme", authority: null));

        Assert.True(client.TryGetSuccess(out var found), client.ToString());
        Assert.Equal([GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], found.EffectiveGrantTypes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADocumentClientNamingNoResource_GetsTheHostsListOrNone(bool hostNamesOne)
    {
        var resource = new Uri("https://orders.example.com");
        Serve(DocumentDeclaring([ClientAuthenticationMethods.PrivateKeyJwt]));
        await using var host = CreateHost(options => options.NewClientOptions = options.NewClientOptions with
        {
            AllowedResources = hostNamesOne ? [resource] : [],
        });

        var client = await FindAsync(host, TenantListing("acme", authority: null));

        Assert.True(client.TryGetSuccess(out var found), client.ToString());
        Assert.Equal(hostNamesOne ? [resource] : [], found.AllowedResources!);
        Assert.Equal(hostNamesOne, found.MayGetTokenFor(resource));
    }

    // One document is held for all tenants, and each judges it by the methods it admits
    [Fact]
    public async Task ATenantAdmittingNoneOfTheMethods_RefusesTheClient_WhileAnotherServesIt()
    {
        using var authority = TestCertificateAuthority.Create();
        Serve(DocumentDeclaring([ClientAuthenticationMethods.TlsClientAuth]));
        await using var host = CreateHost();

        var refused = await FindAsync(host, TenantListing("plain", authority: null));
        var served = await FindAsync(host, TenantListing("acme", authority));

        Assert.False(refused.TryGetSuccess(out _));
        Assert.True(served.TryGetSuccess(out var found), served.ToString());
        Assert.Equal(ClientAuthenticationMethods.TlsClientAuth, found.TokenEndpointAuthMethod);
        Assert.Equal(1, _origin.RequestsTo(ClientId));
    }

    // FAPI 2.0 Security Profile section 5.3.2.1 refuses public clients, so none is never chosen there
    [Theory]
    [InlineData(new[] { ClientAuthenticationMethods.None, ClientAuthenticationMethods.PrivateKeyJwt },
        ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(new[] { ClientAuthenticationMethods.None }, null)]
    public async Task AFapiTenant_HoldsTheClientToAMethodItAdmits_OrRefusesIt(string[] declared, string? chosen)
    {
        Serve(DocumentDeclaring(declared));
        await using var host = CreateHost();
        var tenant = TenantListing("fapi", authority: null, ClientSecurityProfile.Fapi2);

        var client = await FindAsync(host, tenant);

        if (chosen is null)
        {
            Assert.False(client.TryGetSuccess(out _));
            return;
        }

        Assert.True(client.TryGetSuccess(out var found), client.ToString());
        Assert.Equal(chosen, found.TokenEndpointAuthMethod);
    }

    private static JsonObject DocumentDeclaring(string[] methods)
    {
        var document = PublicClientDocument();
        document.Remove(RegistrationMembers.TokenEndpointAuthMethod);
        document[RegistrationMembers.TokenEndpointAuthMethodsSupported] = new JsonArray([..methods.Select(m => JsonValue.Create(m))]);
        document[RegistrationMembers.TlsClientAuthSubjectDn] = "CN=client";
        document[RegistrationMembers.Jwks] = JsonNode.Parse(PublicSigningKeys);
        return document;
    }

    private static TenantDefinition TenantListing(
        string id,
        TestCertificateAuthority? authority,
        ClientSecurityProfile profile = ClientSecurityProfile.None) => new()
    {
        DefaultSecurityProfile = profile,
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
        Id = id,
        Issuer = new Uri($"https://{id}.example.com"),
        TlsClientAuthCertificateAuthorities = authority is null ? [] : [authority.RootEncoded],
    };

    private static async Task<Abblix.Utils.Result<ClientInfo, ClientAbsence>> FindAsync(
        WebApplicationFactory<Program> host,
        TenantDefinition tenant)
    {
        using var scope = host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>().FindClientAsync(tenant, ClientId);
    }
}
