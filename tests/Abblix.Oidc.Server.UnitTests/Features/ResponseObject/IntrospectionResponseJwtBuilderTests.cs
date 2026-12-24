// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ResponseObject;

public class IntrospectionResponseJwtBuilderTests
{
    private const string Issuer = "https://auth.example.com";

    private JsonWebToken? _signed;

    private ClientJwtRefusal? _refusal;

    private IntrospectionResponseJwtBuilder Builder()
    {
        var formatter = new Mock<IClientJwtFormatter>(MockBehavior.Strict);
        formatter
            .Setup(f => f.FormatAsync(It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .Callback<JsonWebToken, ClientInfo, ClientJwtEncryption>((token, _, _) => _signed = token)
            .Returns(() => _refusal is null
                ? Task.FromResult("header.payload.signature")
                : Task.FromException<string>(new ClientJwtRefusedException(_refusal)));

        return new IntrospectionResponseJwtBuilder(
            formatter.Object,
            TimeProvider.System,
            Mock.Of<IIssuerProvider>(provider => provider.GetIssuer() == Issuer));
    }

    private static ClientInfo Client(string algorithm = SigningAlgorithms.None)
        => new(TestConstants.DefaultClientId) { IntrospectionSignedResponseAlgorithm = algorithm };

    // RFC 9701 section 6, introspection_signed_response_alg: "The default, if omitted, is RS256"
    [Theory]
    [InlineData(SigningAlgorithms.None, SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.ES384, SigningAlgorithms.ES384)]
    public async Task TheJwt_IsSignedWithTheClientsAlgorithmOrRs256(string registered, string expected)
    {
        await Builder().BuildAsync(Client(registered), new JsonObject());

        Assert.Equal(expected, _signed?.Header.Algorithm);
    }

    [Theory]
    [InlineData(SigningAlgorithms.None, SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.PS384, SigningAlgorithms.PS384)]
    public async Task AServerWithoutTheSigningKey_IsTheFormattersRefusalAnsweredAsNotAcceptable(
        string registered, string expected)
    {
        _refusal = new ClientJwtRefusal(ClientJwtRefusalCause.NoSigningKey, "no signing key");

        var result = await Builder().BuildAsync(Client(registered), new JsonObject());

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<NotAcceptableError>(error);
        Assert.Equal(expected, _signed?.Header.Algorithm);
    }

    // No JSON fallback here: it would send the response in the clear to a client that registered it encrypted
    [Fact]
    public async Task AClientWithoutAnEncryptionKey_IsTheFormattersRefusal()
    {
        _refusal = new ClientJwtRefusal(ClientJwtRefusalCause.NoClientEncryptionKey, "cannot be issued");

        var result = await Builder().BuildAsync(Client(), new JsonObject());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Same(_refusal, error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    // RFC 9701 section 5; the JWT SHOULD NOT carry exp
    [Fact]
    public async Task TheJwt_CarriesWhatSection5Requires()
    {
        await Builder().BuildAsync(Client(), new JsonObject { [IntrospectionSuccess.Parameters.Active] = true });

        Assert.NotNull(_signed);
        Assert.Equal(JsonWebTokenTypes.TokenIntrospection, _signed.Header.Type);
        Assert.Equal(Issuer, _signed.Payload.Issuer);
        Assert.Equal([TestConstants.DefaultClientId], _signed.Payload.Audiences);
        Assert.NotNull(_signed.Payload.IssuedAt);
        Assert.Null(_signed.Payload.ExpiresAt);
        Assert.True(_signed.Payload[IanaClaimTypes.TokenIntrospection]![IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }
}
