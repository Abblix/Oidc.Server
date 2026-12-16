// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class JwksUriValidatorTests
{
    private static JwksUriValidator CreateValidator(SecureHttpFetchOptions options)
        => new(new SecureUriValidator(Options.Create(options), NullLogger<SecureUriValidator>.Instance));

    // Secure defaults: https-only, private networks blocked.
    private static SecureHttpFetchOptions SecureDefaults => new();

    private static ClientRegistrationValidationContext Context(Uri? jwksUri)
        => new(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            JwksUri = jwksUri,
        });

    [Fact]
    public async Task ValidateAsync_WithNoJwksUri_ReturnsNull()
        => Assert.Null(await CreateValidator(SecureDefaults).ValidateAsync(SingleIssuer.Tenant, Context(null)));

    [Fact]
    public async Task ValidateAsync_WithAnAbsoluteUri_ReturnsNull()
        => Assert.Null(await CreateValidator(SecureDefaults)
            .ValidateAsync(SingleIssuer.Tenant, Context(new Uri("https://client.example.com/.well-known/jwks.json"))));

    // A dot is legal in a URI scheme, so host:port with no scheme parses as an ABSOLUTE URI with an empty Host,
    // which an absoluteness check alone would accept
    [Theory]
    [InlineData("/.well-known/jwks.json", UriKind.Relative)]
    [InlineData("http://client.example.com/.well-known/jwks.json", UriKind.Absolute)]
    [InlineData("https://localhost/.well-known/jwks.json", UriKind.Absolute)]
    [InlineData("client.example.com:8080/.well-known/jwks.json", UriKind.Absolute)]
    [InlineData("www.example.com:443/jwks", UriKind.Absolute)]
    public async Task ValidateAsync_WithAValueThePolicyRefuses_ReturnsInvalidClientMetadata(
        string uri,
        UriKind kind)
    {
        var result = await CreateValidator(SecureDefaults).ValidateAsync(SingleIssuer.Tenant, Context(new Uri(uri, kind)));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);

        // Naming the member: invalid_client_metadata alone leaves a registrant guessing which one is meant
        Assert.Contains(
            ClientRegistrationRequest.Parameters.JwksUri,
            result.ErrorDescription,
            StringComparison.Ordinal);
    }

    // AllowedDestinations names a service inside the deployment's own network, reached over plain HTTP, and the
    // fetch policy checks it first, so requiring https here would refuse an address the policy allows
    [Fact]
    public async Task ValidateAsync_WithANamedDestinationOverHttp_ReturnsNull()
    {
        var options = new SecureHttpFetchOptions
        {
            AllowedDestinations = [new Uri("http://keys.internal:8080/jwks")],
        };

        var result = await CreateValidator(options)
            .ValidateAsync(SingleIssuer.Tenant, Context(new Uri("http://keys.internal:8080/jwks")));

        Assert.Null(result);

        // The control: the same address is refused under the defaults, so what this row measures is the
        // named destination and not a policy that permits everything.
        Assert.NotNull(await CreateValidator(SecureDefaults)
            .ValidateAsync(SingleIssuer.Tenant, Context(new Uri("http://keys.internal:8080/jwks"))));
    }

    // Shows the host:port values reach the validator as absolute URIs, so their refusal comes from the policy
    // and not from relativeness
    [Theory]
    [InlineData("client.example.com:8080/.well-known/jwks.json")]
    [InlineData("www.example.com:443/jwks")]
    public void AHostAndPortWithNoScheme_ParsesAsAbsoluteWithNoHost(string value)
    {
        var uri = new Uri(value, UriKind.Absolute);

        Assert.True(uri.IsAbsoluteUri);
        Assert.Equal(string.Empty, uri.Host);
    }
}
