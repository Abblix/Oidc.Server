// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Mvc.Formatters;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Microsoft.AspNetCore.Mvc;
using ModelResponse = Abblix.Oidc.Server.Model.ConfigurationResponse;
using EndpointResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;

namespace Abblix.Oidc.Server.UnitTests.Mvc.Controllers;

public class DiscoveryControllerMtlsTests
{
    private readonly Mock<IOptionsSnapshot<OidcOptions>> _optionsMock;
    private readonly Mock<IOidcEndpointResolver> _endpointResolverMock;
    private readonly ConfigurationResponseFormatter _formatter;
    private readonly OidcOptions _oidcOptions;
    // The tenant the document describes, so its issuer is the one the response names
    private readonly TestIssuer _issuer = new() { Issuer = new Uri("https://example.com") };

    public DiscoveryControllerMtlsTests()
    {
        _optionsMock = new Mock<IOptionsSnapshot<OidcOptions>>();
        _endpointResolverMock = new Mock<IOidcEndpointResolver>();

        _oidcOptions = new OidcOptions
        {
            Discovery = new DiscoveryOptions
            {
                AllowEndpointPathsDiscovery = true,
            },
            EnabledEndpoints = OidcEndpoints.Token | OidcEndpoints.Revocation |
                              OidcEndpoints.Introspection | OidcEndpoints.UserInfo,
        };

        _optionsMock.Setup(x => x.Value).Returns(_oidcOptions);

        SetupEndpointResolver();

        // SignedMetadata defaults off in these fixtures, so the signing collaborator is
        // never exercised - supplied only to satisfy the constructor.
        _formatter = new ConfigurationResponseFormatter(
            _optionsMock.Object,
            _endpointResolverMock.Object,
            Mock.Of<ISignedMetadataProvider>(),
            SingleIssuer.AccessorOf(() => _issuer));
    }

    // Only the members OpenID Connect Discovery 1.0 section 3 marks REQUIRED, the rest left absent on purpose
    private static ConfigurationResponse MinimalResponse() => new()
    {
        Issuer = new Uri("https://example.com"),
        ResponseTypesSupported = [ResponseTypes.Code],
        IdTokenSigningAlgValuesSupported = ["RS256"],
        SubjectTypesSupported = ["public"],
    };

    private async Task<ModelResponse> FormatAsync(EndpointResponse response)
    {
        var result = Assert.IsAssignableFrom<ObjectResult>(await _formatter.FormatResponseAsync(response));
        return Assert.IsType<ModelResponse>(result.Value);
    }

    [Fact]
    public async Task ConfigurationAsync_WithNoMtlsConfiguration_ShouldNotIncludeMtlsAliases()
    {
        var baseResponse = MinimalResponse();

        var result = await FormatAsync(baseResponse);

        Assert.Null(result.MtlsEndpointAliases);
    }

    // A client without a certificate follows the ordinary endpoints, so a document fetched on the mutual TLS host names
    // them on the issuer's host and keeps only the aliases on the mutual TLS one
    [Theory]
    [InlineData("https://mtls.example.com", "https://mtls.example.com/token")]
    [InlineData("https://mtls.example.com", "https://mtls.example.com:8443/token")]
    [InlineData("https://mtls.example.com", "https://mtls.example.com./token")]
    [InlineData("https://мтлс.example.com", "https://xn--k1abqc.example.com/token")]
    public async Task ADocumentFetchedOnTheMutualTlsHost_NamesTheOrdinaryEndpointsOnTheIssuersHost(
        string mtlsBaseUri,
        string resolved)
    {
        _issuer.MtlsBaseUri = new Uri(mtlsBaseUri);
        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.Token))
            .Returns(new Uri(resolved));

        var result = await FormatAsync(MinimalResponse());
        Assert.Equal(new Uri("https://example.com/token"), result.TokenEndpoint);
        Assert.Equal(new Uri(new Uri(mtlsBaseUri), "/token"), result.MtlsEndpointAliases?.TokenEndpoint);
    }

    // A resolved path is kept as is on the host the endpoint is moved to: a leading empty segment stays a path rather
    // than naming a host, and an escaped character stays escaped
    [Theory]
    [InlineData("https://example.com//t1/token", "https://mtls.example.com//t1/token", "https://example.com//t1/token")]
    [InlineData("https://mtls.example.com//t1/token", "https://mtls.example.com//t1/token", "https://example.com//t1/token")]
    [InlineData("https://example.com/t%2Fa/token", "https://mtls.example.com/t%2Fa/token", "https://example.com/t%2Fa/token")]
    public async Task AnEndpointsPath_IsKeptAsResolved_OnTheHostItIsMovedTo(
        string resolved,
        string alias,
        string ordinary)
    {
        _issuer.MtlsBaseUri = new Uri("https://mtls.example.com");
        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.Token))
            .Returns(new Uri(resolved));

        var result = await FormatAsync(MinimalResponse());
        Assert.Equal(alias, result.MtlsEndpointAliases?.TokenEndpoint?.OriginalString);
        Assert.Equal(ordinary, result.TokenEndpoint?.OriginalString);
    }

    [Fact]
    public async Task ConfigurationAsync_WithMtlsBaseUriOnly_ShouldAutoComputeAliases()
    {
        _issuer.MtlsBaseUri = new Uri("https://mtls.example.com");
        var baseResponse = MinimalResponse();

        var result = await FormatAsync(baseResponse);

        Assert.NotNull(result.MtlsEndpointAliases);
        Assert.Equal(new Uri("https://mtls.example.com/token"), result.MtlsEndpointAliases.TokenEndpoint);
        Assert.Equal(new Uri("https://mtls.example.com/revocation"), result.MtlsEndpointAliases.RevocationEndpoint);
        Assert.Equal(new Uri("https://mtls.example.com/introspection"), result.MtlsEndpointAliases.IntrospectionEndpoint);
        Assert.Equal(new Uri("https://mtls.example.com/userinfo"), result.MtlsEndpointAliases.UserInfoEndpoint);
    }

    // RFC 8705 section 5: an alias block names one or more endpoints, so a document naming none carries no block
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADocumentNamingNoEndpoint_CarriesNoAliasBlock(bool pathsHidden)
    {
        _issuer.MtlsBaseUri = new Uri("https://mtls.example.com");
        if (pathsHidden)
            _oidcOptions.Discovery.AllowEndpointPathsDiscovery = false;
        else
            _oidcOptions.EnabledEndpoints = 0;

        var result = await FormatAsync(MinimalResponse());
        Assert.Null(result.TokenEndpoint);
        Assert.Null(result.MtlsEndpointAliases);
    }

    [Fact]
    public async Task ConfigurationAsync_WithMtlsBaseUriDifferentPort_ShouldPreservePort()
    {
        _issuer.MtlsBaseUri = new Uri("https://mtls.example.com:8443");
        var baseResponse = MinimalResponse();

        var result = await FormatAsync(baseResponse);

        Assert.NotNull(result.MtlsEndpointAliases);
        Assert.Equal(new Uri("https://mtls.example.com:8443/token"), result.MtlsEndpointAliases.TokenEndpoint);
        Assert.Equal(8443, result.MtlsEndpointAliases.TokenEndpoint!.Port);
    }

    // RFC 8705 section 3.3 discovery flag
    [Fact]
    public async Task ConfigurationAsync_WithCertificateBoundTokensSupported_ShouldSurfaceFlag()
    {
        var baseResponse = MinimalResponse() with { TlsClientCertificateBoundAccessTokens = true };

        var result = await FormatAsync(baseResponse);

        Assert.True(result.TlsClientCertificateBoundAccessTokens);
    }

    [Fact]
    public async Task ConfigurationAsync_WithoutCertificateBoundTokens_ShouldOmitFlag()
    {
        var baseResponse = MinimalResponse();

        var result = await FormatAsync(baseResponse);

        Assert.Null(result.TlsClientCertificateBoundAccessTokens);
    }

    private void SetupEndpointResolver()
    {
        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.Token))
            .Returns(new Uri("https://example.com/token"));

        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.Revocation))
            .Returns(new Uri("https://example.com/revocation"));

        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.Introspection))
            .Returns(new Uri("https://example.com/introspection"));

        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.UserInfo))
            .Returns(new Uri("https://example.com/userinfo"));
    }
}
