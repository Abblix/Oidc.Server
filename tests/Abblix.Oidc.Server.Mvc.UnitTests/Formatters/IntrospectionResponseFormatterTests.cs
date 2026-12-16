// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.Formatters;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Moq;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Formatters;

public class IntrospectionResponseFormatterTests
{
    private const string Issuer = "https://auth.example.com";
    private const string ClientId = "test_client";
    private const string EncodedJwt = "header.payload.signature";

    private readonly Mock<IClientJwtFormatter> _clientJwtFormatter = new(MockBehavior.Strict);

    private async Task<ActionResult> FormatAsync(IntrospectionSuccess success, string? acceptHeader)
    {
        var tenantAccessor = Mock.Of<ITenantAccessor>(accessor => accessor.Current == new TenantContext
        {
            Tenant = new TenantDefinition { Id = "main", Issuer = new Uri(Issuer) },
        });

        var httpContext = new DefaultHttpContext();
        if (acceptHeader != null)
            httpContext.Request.Headers.Accept = acceptHeader;

        var httpContextAccessor = new Mock<IHttpContextAccessor>();
        httpContextAccessor.Setup(a => a.HttpContext).Returns(httpContext);

        var formatter = new IntrospectionResponseFormatter(
            tenantAccessor,
            new IntrospectionResponseJwtBuilder(
                _clientJwtFormatter.Object,
                TimeProvider.System,
                Mock.Of<IAuthServiceKeysProvider>(provider =>
                    provider.GetSigningKeys(It.IsAny<TenantDefinition>(), It.IsAny<bool>()) ==
                    new JsonWebKey[] { JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, null, 2048) }
                        .ToAsyncEnumerable()),
                Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered),
            httpContextAccessor.Object);

        Result<IntrospectionSuccess, OidcError> response = success;
        return await formatter.FormatResponseAsync(new IntrospectionRequest { Token = "token" }, response);
    }

    private static IntrospectionSuccess ActiveResponse(string signedResponseAlgorithm) => new(
        true,
        new JsonObject { [IanaClaimTypes.Sub] = "user_123" },
        new ClientInfo(ClientId) { IntrospectionSignedResponseAlgorithm = signedResponseAlgorithm });

    // RFC 9701 section 6: "The default, if omitted, is RS256".
    [Fact]
    public async Task FormatResponseAsync_WhenClientHasNoSignedAlgorithm_SignsWithRs256()
    {
        JsonWebToken? capturedToken = null;
        _clientJwtFormatter
            .Setup(f => f.FormatAsync(It.IsAny<TenantDefinition>(), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, _, _) => capturedToken = token)
            .ReturnsAsync(EncodedJwt);

        var result = await FormatAsync(ActiveResponse(SigningAlgorithms.None), MediaTypes.TokenIntrospectionJwt);

        Assert.Equal(EncodedJwt, Assert.IsType<ContentResult>(result).Content);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken?.Header.Algorithm);
    }

    // RFC 7662 section 2.2 makes active a JSON boolean.
    [Fact]
    public async Task FormatResponseAsync_WhenClientHasNoSignedAlgorithmAndAsksForJson_ReturnsPlainJson()
    {
        var result = await FormatAsync(ActiveResponse(SigningAlgorithms.None), "application/json");

        var json = Assert.IsType<JsonResult>(result);
        var introspection = Assert.IsType<JsonObject>(json.Value);
        Assert.True(introspection[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());

        _clientJwtFormatter.Verify(
            f => f.FormatAsync(It.IsAny<TenantDefinition>(), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()),
            Times.Never);
    }

    // RFC 9701 section 5 answers a caller that authenticated with nothing with HTTP 400; a credential that is
    // invalid gets 401 (RFC 7662 section 2.3, RFC 6749 section 5.2).
    [Fact]
    public async Task FormatResponseAsync_AnUnauthenticatedCaller_Is400AndAFailedCredentialIsNot()
    {
        var unauthenticated = await FormatFailureAsync(new UnauthenticatedCallerError("no credential"));
        var failed = await FormatFailureAsync(new OidcError(ErrorCodes.InvalidClient, "wrong credential"));

        Assert.Equal(StatusCodes.Status400BadRequest, Assert.IsType<BadRequestObjectResult>(unauthenticated).StatusCode);
        Assert.IsNotType<BadRequestObjectResult>(failed);
    }

    // RFC 9110 section 15.5.7: a JWT the server cannot sign is answered 406 Not Acceptable.
    [Fact]
    public async Task FormatResponseAsync_AJwtNoKeyProduces_Is406()
    {
        var result = await FormatFailureAsync(new NotAcceptableError("no key"));

        Assert.Equal(StatusCodes.Status406NotAcceptable, Assert.IsType<ObjectResult>(result).StatusCode);
    }

    private async Task<ActionResult> FormatFailureAsync(OidcError error)
    {
        var tenantAccessor = Mock.Of<ITenantAccessor>(accessor => accessor.Current == new TenantContext
        {
            Tenant = new TenantDefinition { Id = "main", Issuer = new Uri(Issuer) },
        });
        var formatter = new IntrospectionResponseFormatter(
            tenantAccessor,
            Mock.Of<IIntrospectionResponseJwtBuilder>(MockBehavior.Strict),
            Mock.Of<IHttpContextAccessor>());

        return await formatter.FormatResponseAsync(new IntrospectionRequest { Token = "token" }, error);
    }

    [Fact]
    public async Task FormatResponseAsync_WhenTokenInactive_ReturnsBooleanFalse()
    {
        var inactiveResponse = new IntrospectionSuccess(
            false,
            null,
            new ClientInfo(ClientId) { IntrospectionSignedResponseAlgorithm = SigningAlgorithms.None });

        var result = await FormatAsync(inactiveResponse, acceptHeader: null);

        // The dangerous regression case: a string "false" is truthy for lenient JSON consumers, so a revoked
        // token would read as active. The boolean false has no such failure mode.
        var json = Assert.IsType<JsonResult>(result);
        var introspection = Assert.IsType<JsonObject>(json.Value);
        Assert.False(introspection[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }

    // RFC 9110 section 12.4.2: a quality value of 0 "means 'not acceptable'".
    [Fact]
    public async Task FormatResponseAsync_WhenJwtIsNotAcceptable_ReturnsPlainJson()
    {
        var result = await FormatAsync(
            ActiveResponse(SigningAlgorithms.RS256), $"application/json, {MediaTypes.TokenIntrospectionJwt};q=0");

        Assert.IsType<JsonResult>(result);
    }

    // ES256 under an RSA key alone: a caller accepting JSON too gets the document it named, otherwise 406.
    [Theory]
    [InlineData(MediaTypes.TokenIntrospectionJwt + ", " + System.Net.Mime.MediaTypeNames.Application.Json, typeof(JsonResult))]
    [InlineData(MediaTypes.TokenIntrospectionJwt, typeof(ObjectResult))]
    public async Task FormatResponseAsync_AJwtNoKeyProduces_FallsBackOnlyToAnAcceptedJson(string accept, System.Type expected)
    {
        _clientJwtFormatter
            .Setup(f => f.FormatAsync(It.IsAny<TenantDefinition>(), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(new ClientJwtRefusal(ClientJwtRefusalCause.NoTenantSigningKey, "no signing key"));

        var result = await FormatAsync(ActiveResponse(SigningAlgorithms.ES256), accept);

        Assert.IsType(expected, result);
    }

    [Fact]
    public async Task FormatResponseAsync_WhenClientDidNotRequestJwt_ReturnsPlainJson()
    {
        var result = await FormatAsync(ActiveResponse(SigningAlgorithms.RS256), "application/json");

        Assert.IsType<JsonResult>(result);
        _clientJwtFormatter.Verify(
            f => f.FormatAsync(It.IsAny<TenantDefinition>(), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()),
            Times.Never);
    }

    [Fact]
    public async Task FormatResponseAsync_WhenClientRegisteredAlgAndRequestsJwt_ReturnsJwt()
    {
        JsonWebToken? capturedToken = null;
        _clientJwtFormatter
            .Setup(f => f.FormatAsync(It.Is<TenantDefinition>(tenant => tenant.Id == "main"), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, _, _) => capturedToken = token)
            .ReturnsAsync(EncodedJwt);

        var result = await FormatAsync(ActiveResponse(SigningAlgorithms.RS256), MediaTypes.TokenIntrospectionJwt);

        var content = Assert.IsType<ContentResult>(result);
        Assert.Equal(MediaTypes.TokenIntrospectionJwt, content.ContentType);
        Assert.Equal(EncodedJwt, content.Content);

        // RFC 9701 section 5: typ header is the introspection JWT type, signed with the client's algorithm, addressed to
        // the client, and the response carried under the token_introspection claim.
        Assert.NotNull(capturedToken);
        Assert.Equal(JsonWebTokenTypes.TokenIntrospection, capturedToken.Header.Type);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
        Assert.Contains(ClientId, capturedToken.Payload.Audiences);

        var introspection = capturedToken.Payload[IanaClaimTypes.TokenIntrospection]!.AsObject();
        Assert.Equal("user_123", introspection[IanaClaimTypes.Sub]!.GetValue<string>());
        Assert.True(introspection[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }

    // RFC 6749 section 5.2: with no key to encrypt under, the JWT is refused as unauthorized_client and the
    // plain document is not sent in its place.
    [Theory]
    [InlineData(MediaTypes.TokenIntrospectionJwt)]
    [InlineData(MediaTypes.TokenIntrospectionJwt + ", " + System.Net.Mime.MediaTypeNames.Application.Json)]
    public async Task FormatResponseAsync_AClientThatCannotBeEncryptedTo_IsRefusedTheResponse(string accept)
    {
        _clientJwtFormatter
            .Setup(f => f.FormatAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(new OidcError(ErrorCodes.UnauthorizedClient, "no key to encrypt to"));

        var result = await FormatAsync(ActiveResponse(SigningAlgorithms.RS256), accept);

        var refused = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, Assert.IsType<ErrorResponse>(refused.Value).Error);
    }
}
