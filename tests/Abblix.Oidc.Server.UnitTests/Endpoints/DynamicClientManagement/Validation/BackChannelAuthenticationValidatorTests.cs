// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Model;
using Moq;
using Abblix.Oidc;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class BackChannelAuthenticationValidatorTests
{
    private readonly Mock<IJsonWebTokenValidator> _jwtValidator;
    private readonly BackChannelAuthenticationValidator _validator;

    public BackChannelAuthenticationValidatorTests()
    {
        _jwtValidator = new Mock<IJsonWebTokenValidator>(MockBehavior.Strict);
        _validator = new BackChannelAuthenticationValidator(_jwtValidator.Object);
    }

    private ClientRegistrationValidationContext CreateContext(
        string? tokenDeliveryMode = null,
        Uri? notificationEndpoint = null,
        string? signingAlg = null)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            BackChannelTokenDeliveryMode = tokenDeliveryMode,
            BackChannelClientNotificationEndpoint = notificationEndpoint,
            BackChannelAuthenticationRequestSigningAlg = signingAlg
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoBackChannelConfig_ShouldReturnNull()
    {
        var context = CreateContext();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PollModeWithoutEndpoint_ShouldReturnNull()
    {
        var context = CreateContext(tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PollModeWithEndpoint_ShouldReturnError()
    {
        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll,
            notificationEndpoint: new Uri("https://example.com/notify"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_PingModeWithoutEndpoint_ShouldReturnError()
    {
        var context = CreateContext(tokenDeliveryMode: BackchannelTokenDeliveryModes.Ping);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_PingModeWithEndpoint_ShouldReturnNull()
    {
        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Ping,
            notificationEndpoint: new Uri("https://example.com/notify"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // CIBA Core 1.0 Section 4: "It MUST be an HTTPS URL." The TLS requirement of Section 9 is not a property of
    // the registered value, so nothing here can check it.
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    [InlineData(BackchannelTokenDeliveryModes.Push)]
    public async Task ValidateAsync_NotificationEndpointNotHttps_ShouldReturnError(string deliveryMode)
    {
        var context = CreateContext(
            tokenDeliveryMode: deliveryMode,
            notificationEndpoint: new Uri("http://client.example.com/notify"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_PushModeWithoutEndpoint_ShouldReturnError()
    {
        var context = CreateContext(tokenDeliveryMode: BackchannelTokenDeliveryModes.Push);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_PushModeWithEndpoint_ShouldReturnNull()
    {
        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Push,
            notificationEndpoint: new Uri("https://example.com/notify"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedDeliveryMode_ShouldReturnError()
    {
        var context = CreateContext(tokenDeliveryMode: "custom-mode");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithSupportedSigningAlg_ShouldReturnNull()
    {
        _jwtValidator
            .Setup(v => v.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll,
            signingAlg: SigningAlgorithms.RS256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnsupportedSigningAlg_ShouldReturnError()
    {
        _jwtValidator
            .Setup(v => v.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256]);

        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll,
            signingAlg: SigningAlgorithms.ES512);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("SonarAnalyzer", "S4144",
        Justification = "Separate CIBA scenarios that happen to share identical setup; names document distinct spec requirements.")]
    public async Task ValidateAsync_WithoutSigningAlg_ShouldReturnNull()
    {
        var context = CreateContext(tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_SigningAlgCaseSensitive_ShouldReturnError()
    {
        _jwtValidator
            .Setup(v => v.SigningAlgorithmsSupported)
            .Returns(["RS256"]);

        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll,
            signingAlg: "rs256");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptySigningAlg_ShouldReturnNull()
    {
        var context = CreateContext(
            tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll,
            signingAlg: string.Empty);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // Uri.Scheme throws on a relative URI, and the JSON deserializer does not honor [AbsoluteUri], so the
    // validator checks absoluteness itself.
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    [InlineData(BackchannelTokenDeliveryModes.Push)]
    public async Task ValidateAsync_ARelativeNotificationEndpoint_IsRefusedRatherThanFaulting(string mode)
    {
        var context = CreateContext(mode, new Uri("/cb", UriKind.Relative));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        // One member answers with one code however it is wrong.
        Assert.Equal(ErrorCodes.InvalidClientMetadata, Assert.IsType<OidcError>(result).Error);
    }

    // The refusals share one error code, so a fragment of the description tells them apart, without pinning
    // the whole wording.
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://client.example/cb", null, "is invalid if")]
    [InlineData(BackchannelTokenDeliveryModes.Ping, null, null, "is required if")]
    [InlineData(BackchannelTokenDeliveryModes.Push, null, null, "is required if")]
    [InlineData("carrier-pigeon", null, null, "delivery mode is not supported")]
    // The rows pairing an http endpoint with poll or an unsupported mode pin the order: a client wrong about its
    // mode is told about the mode, not the scheme.
    [InlineData("carrier-pigeon", "http://client.example/cb", null, "delivery mode is not supported")]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "http://client.example/cb", null, "is invalid if")]
    [InlineData(BackchannelTokenDeliveryModes.Ping, "http://client.example/cb", null, "HTTPS scheme")]
    [InlineData(BackchannelTokenDeliveryModes.Poll, null, "NOPE", "signing algorithm is not supported")]
    public async Task ValidateAsync_EachRefusal_SaysWhichThingIsWrong(
        string mode, string? endpoint, string? signingAlg, string fragment)
    {
        _jwtValidator
            .Setup(v => v.SigningAlgorithmsSupported)
            .Returns([SigningAlgorithms.RS256, SigningAlgorithms.ES256]);

        var context = CreateContext(
            mode,
            endpoint is null ? null : new Uri(endpoint, UriKind.Absolute),
            signingAlg);

        var result = Assert.IsType<OidcError>(await _validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.Contains(fragment, result.ErrorDescription, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateAsync_APlainHttpNotificationEndpoint_IsRefusedAsRegistrationMetadata()
    {
        var context = CreateContext(
            BackchannelTokenDeliveryModes.Ping,
            new Uri("http://client.example/cb", UriKind.Absolute));

        var result = Assert.IsType<OidcError>(await _validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // The unsupported-mode arm must not take a null mode, which is neither poll, ping nor push.
    [Fact]
    public async Task ValidateAsync_NoDeliveryModeAtAll_IsNotAnUnsupportedMode()
    {
        var context = CreateContext(notificationEndpoint: new Uri("https://client.example/cb"));

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }

    // The strict mock has no SigningAlgorithmsSupported setup, so reaching the algorithm check throws. A
    // registration asking for no CIBA is not asking for the CIBA signing algorithm.
    [Fact]
    public async Task ValidateAsync_NoDeliveryMode_IsNotJudgedOnItsCibaSigningAlgorithm()
    {
        var context = CreateContext(signingAlg: "NOPE");

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }

    // CIBA Core 1.0 sections 7.1 and 10.1 have the client authenticate at both endpoints, so "none" is refused.
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, true)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false)]
    public async Task ValidateAsync_PollModeAndAuthenticationMethod_IsRefusedOnlyWithoutAuthentication(
        string authenticationMethod,
        bool refused)
    {
        var request = CreateContext(tokenDeliveryMode: BackchannelTokenDeliveryModes.Poll).Request with
        {
            TokenEndpointAuthMethod = authenticationMethod,
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, new ClientRegistrationValidationContext(request));

        if (refused)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, Assert.IsType<OidcError>(result).Error);
        else
            Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PublicClientWithoutBackChannel_IsAccepted()
    {
        var request = CreateContext().Request with { TokenEndpointAuthMethod = ClientAuthenticationMethods.None };

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, new ClientRegistrationValidationContext(request)));
    }
}
