// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using Abblix.Oidc.Server.E2E.Tests;

namespace Abblix.Oidc.Server.MinimalApi.E2E.Tests;

public sealed class DiscoveryMetadataTests(TestFactory factory) : IClassFixture<TestFactory>
{
    private static readonly Uri MtlsBaseUri = new("https://mtls.example.com");

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestFactory.BaseAddress,
        });

    private WebApplicationFactory<Program> HostWith(Action<OidcOptions> configure)
        => factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.PostConfigure(configure)));

    private WebApplicationFactory<Program> HostWithMtls(Uri mtlsBaseUri, Action<OidcOptions>? configure = null)
        => factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.PostConfigure<TestTenantSettings>(tenant => tenant.MtlsBaseUri = mtlsBaseUri);
                services.PostConfigure(configure ?? (_ => { }));
            }));

    // The paths must survive the rebase: an alias with the right host and a wrong path is a 404 for every
    // certificate-bound client.
    [Fact]
    public async Task A_configured_mtls_base_publishes_aliases_on_that_host_with_the_same_paths()
    {
        await using var host = HostWithMtls(MtlsBaseUri);
        var client = CreateClientFor(host);

        var discovery = await client.FetchDiscoveryAsync();

        var aliases = discovery[ConfigurationResponse.Parameters.MtlsEndpointAliases]?.AsObject();
        Assert.NotNull(aliases);

        var aliasedToken = new Uri(
            aliases[ConfigurationResponse.Parameters.TokenEndpoint]!.GetValue<string>());
        var token = new Uri(OidcFlows.Endpoint(discovery, ConfigurationResponse.Parameters.TokenEndpoint));

        Assert.Equal(MtlsBaseUri.GetLeftPart(UriPartial.Authority), aliasedToken.GetLeftPart(UriPartial.Authority));
        Assert.Equal(token.AbsolutePath, aliasedToken.AbsolutePath);
    }

    // An alias for an endpoint switched off sends certificate-bound clients to a 404 they cannot tell from a
    // misconfigured certificate.
    [Fact]
    public async Task A_disabled_endpoint_is_missing_from_the_alias_block_too()
    {
        await using var host = HostWithMtls(
            MtlsBaseUri, options => options.EnabledEndpoints &= ~OidcEndpoints.Revocation);
        var client = CreateClientFor(host);

        var discovery = await client.FetchDiscoveryAsync();

        Assert.Null(discovery[ConfigurationResponse.Parameters.RevocationEndpoint]);

        var aliases = discovery[ConfigurationResponse.Parameters.MtlsEndpointAliases]?.AsObject();
        Assert.NotNull(aliases);
        Assert.Null(aliases[ConfigurationResponse.Parameters.RevocationEndpoint]);

        // The endpoints still served keep their aliases, so switching one off does not empty the block.
        Assert.NotNull(aliases[ConfigurationResponse.Parameters.TokenEndpoint]);
    }

    [Fact]
    public async Task Without_an_mtls_base_the_document_carries_no_aliases()
    {
        var client = CreateClientFor(factory);

        var discovery = await client.FetchDiscoveryAsync();

        Assert.Null(discovery[ConfigurationResponse.Parameters.MtlsEndpointAliases]);
    }

    // RFC 8414 section 2.1: signed_metadata is verified against the published keys, since a client reads it
    // in order not to trust the transport.
    [Fact]
    public async Task Signed_metadata_is_published_and_verifies_against_the_published_keys()
    {
        await using var host = HostWith(options => options.Discovery.SignedMetadata = true);
        var client = CreateClientFor(host);

        var discovery = await client.FetchDiscoveryAsync();

        var signed = discovery[ConfigurationResponse.Parameters.SignedMetadata]?.GetValue<string>();
        Assert.False(string.IsNullOrEmpty(signed), "signed metadata was enabled but the document carried none");

        var jwksUri = OidcFlows.Endpoint(discovery, ConfigurationResponse.Parameters.JwksUri);
        var serverJwks = JsonSerializer.Deserialize<JsonWebKeySet>(
            await client.GetStringAsync(jwksUri, TestContext.Current.CancellationToken));
        Assert.NotNull(serverJwks);

        var issuer = OidcFlows.Endpoint(discovery, ConfigurationResponse.Parameters.Issuer);

        var result = await CreateValidator().ValidateAsync(signed, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            // RFC 8414 section 2.1 requires iss in signed metadata and says nothing about aud, so the
            // audience check is dropped: demanding aud would reject a conforming document.
            Options = ValidationOptions.Default & ~ValidationOptions.RequireValidAudience,
            ValidateIssuer = iss => Task.FromResult(iss.TrimEnd('/') == issuer.TrimEnd('/')),
            ResolveIssuerSigningKeys = _ => serverJwks.Keys.ToAsyncEnumerable(),
        });

        Assert.True(result.TryGetSuccess(out var token),
            result.TryGetFailure(out var error)
                ? $"the signed metadata did not validate: {error.Error} - {error.ErrorDescription}"
                : "the signed metadata did not validate");

        // The point of the signature is that it covers the document, so the claims have to restate it rather
        // than merely be well-formed: an issuer that disagreed with the one beside it is what a client checks.
        Assert.Equal(issuer.TrimEnd('/'), token.Payload.Issuer?.TrimEnd('/'));
    }

    // By default the member is absent, since a client that finds it will try to verify it.
    [Fact]
    public async Task Without_the_option_the_document_carries_no_signed_metadata()
    {
        var client = CreateClientFor(factory);

        var discovery = await client.FetchDiscoveryAsync();

        Assert.Null(discovery[ConfigurationResponse.Parameters.SignedMetadata]);
    }

    private static IJsonWebTokenValidator CreateValidator()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider().GetRequiredService<IJsonWebTokenValidator>();
    }
}
