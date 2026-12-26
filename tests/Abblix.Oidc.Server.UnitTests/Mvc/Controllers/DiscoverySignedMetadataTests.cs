// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Formatters;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Configuration;
using Abblix.Oidc.Server.Mvc.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Microsoft.AspNetCore.Mvc;
using ModelResponse = Abblix.Oidc.Server.Model.ConfigurationResponse;
using EndpointResponse = Abblix.Oidc.Server.Endpoints.Configuration.Interfaces.ConfigurationResponse;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Mvc.Controllers;

// RFC 8414 section 2.1 signed_metadata: a JWS carrying iss, restating the metadata without signed_metadata itself
public class DiscoverySignedMetadataTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string SignedJws = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ4In0.sig";

    private readonly Mock<IOptionsSnapshot<OidcOptions>> _optionsMock = new();
    private readonly Mock<IOidcEndpointResolver> _endpointResolverMock = new();
    private readonly Mock<IJsonWebTokenCreator> _jwtCreatorMock = new(MockBehavior.Strict);
    private readonly Mock<IAuthServiceKeysProvider> _keysProviderMock = new(MockBehavior.Strict);
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 5, 19, 10, 0, 0, TimeSpan.Zero));
    private readonly OidcOptions _oidcOptions;
    private readonly ConfigurationResponseFormatter _formatter;
    private readonly JsonWebKey _signingKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig", Algorithm = SigningAlgorithms.RS256 };

    public DiscoverySignedMetadataTests()
    {
        _oidcOptions = new OidcOptions
        {
            Discovery = new DiscoveryOptions { AllowEndpointPathsDiscovery = true },
            EnabledEndpoints = OidcEndpoints.Token,
        };
        _optionsMock.Setup(x => x.Value).Returns(_oidcOptions);

        _endpointResolverMock
            .Setup(x => x.Resolve(OidcEndpoints.Token))
            .Returns(new Uri("https://example.com/token"));

        _formatter = new ConfigurationResponseFormatter(
            _optionsMock.Object,
            _endpointResolverMock.Object,
            new SignedMetadataProvider(new ProfiledJwtIssuer(_jwtCreatorMock.Object, TestEncryptionAlgorithms.Every), _keysProviderMock.Object, _clock, TestSigningAlgorithms.Registered),
            SingleIssuer.Accessor);
    }

    // Only the members OpenID Connect Discovery 1.0 section 3 marks REQUIRED, the rest left absent on purpose
    private static EndpointResponse MinimalResponse() => new()
    {
        Issuer = new Uri(Issuer),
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
    public async Task SignedMetadataDisabled_OmitsFieldAndDoesNotSign()
    {
        _oidcOptions.Discovery.SignedMetadata = false;

        var result = await FormatAsync(MinimalResponse());
        Assert.Null(result.SignedMetadata);
        _jwtCreatorMock.Verify(
            c => c.IssueAsync(It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), It.IsAny<JsonWebKey?>(),
                It.IsAny<string>(), It.IsAny<string>()),
            Times.Never);
    }

    // A pure JWS even where the deployment has encryption keys, so it stays verifiable against jwks_uri
    [Fact]
    public async Task SignedMetadataEnabled_EmitsPureJws()
    {
        _oidcOptions.Discovery.SignedMetadata = true;
        _keysProviderMock.Setup(p => p.GetSigningKeys(TestTenant.Matched, true)).Returns(new[] { _signingKey }.ToAsyncEnumerable());

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreatorMock
            .Setup(c => c.IssueAsync(It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), It.IsAny<JsonWebKey?>(),
                It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey?, JsonWebKey?, string, string>(
                (_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(SignedJws);

        var result = await FormatAsync(MinimalResponse());

        Assert.Equal(SignedJws, result.SignedMetadata);
        Assert.Null(capturedEncryptionKey);
    }

    [Fact]
    public async Task SignedMetadataEnabled_PayloadRestatesMetadataWithIssAndNoSelfReference()
    {
        _oidcOptions.Discovery.SignedMetadata = true;
        _keysProviderMock.Setup(p => p.GetSigningKeys(TestTenant.Matched, true)).Returns(new[] { _signingKey }.ToAsyncEnumerable());

        JsonWebToken? capturedToken = null;
        _jwtCreatorMock
            .Setup(c => c.IssueAsync(It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), It.IsAny<JsonWebKey?>(),
                It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey?, JsonWebKey?, string, string>((t, _, _, _, _) => capturedToken = t)
            .ReturnsAsync(SignedJws);

        await _formatter.FormatResponseAsync(MinimalResponse());

        Assert.NotNull(capturedToken);
        var payload = capturedToken.Payload.Json;

        Assert.Equal(Issuer, (string?)payload["iss"]);
        Assert.Equal(Issuer, (string?)payload["issuer"]);
        // Published on the issuer's authority, whatever host the endpoint was resolved on
        Assert.Equal(Issuer + "/token", (string?)payload["token_endpoint"]);
        Assert.True(payload.ContainsKey("iat"));
        Assert.False(payload.ContainsKey("signed_metadata"));
        // Null-omission parity with the wire JSON: an unset optional field must be absent,
        // not serialized as null, otherwise "signed values take precedence" asserts the null.
        Assert.False(payload.ContainsKey("acr_values_supported"));
    }

    [Fact]
    public async Task SignedMetadataEnabled_NoSigningKeys_Throws()
    {
        _oidcOptions.Discovery.SignedMetadata = true;
        _keysProviderMock.Setup(p => p.GetSigningKeys(TestTenant.Matched, true)).Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _formatter.FormatResponseAsync(MinimalResponse()));
    }

    // RFC 7517 section 4.4 makes alg OPTIONAL, and a key from an RSA certificate has none, so it must be signed with
    // the standard algorithm for its kind
    [Fact]
    public async Task SignedMetadataEnabled_KeyWithoutAlgorithm_SignsWithTheStandardOneForItsKind()
    {
        _oidcOptions.Discovery.SignedMetadata = true;
        _keysProviderMock
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new JsonWebKey[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig" } }.ToAsyncEnumerable());

        JsonWebToken? capturedToken = null;
        _jwtCreatorMock
            .Setup(c => c.IssueAsync(It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), It.IsAny<JsonWebKey?>(),
                It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey?, JsonWebKey?, string, string>((t, _, _, _, _) => capturedToken = t)
            .ReturnsAsync(SignedJws);

        await _formatter.FormatResponseAsync(MinimalResponse());

        Assert.Equal(SigningAlgorithms.RS256, capturedToken!.Header.Algorithm);
    }
}
