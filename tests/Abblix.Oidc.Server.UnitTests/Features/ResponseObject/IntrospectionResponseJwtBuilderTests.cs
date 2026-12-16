// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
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
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ResponseObject;

public class IntrospectionResponseJwtBuilderTests
{
    private JsonWebToken? _signed;

    private Result<string, OidcError> _formatted = "header.payload.signature";

    private IntrospectionResponseJwtBuilder Builder(params JsonWebKey[] signingKeys)
    {
        var formatter = new Mock<IClientJwtFormatter>(MockBehavior.Strict);
        formatter
            .Setup(f => f.FormatAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, _, _) => _signed = token)
            .ReturnsAsync(() => _formatted);

        var keys = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        keys.Setup(k => k.GetSigningKeys(It.IsAny<TenantDefinition>(), It.IsAny<bool>()))
            .Returns(() => signingKeys.ToAsyncEnumerable());

        return new IntrospectionResponseJwtBuilder(
            formatter.Object, TimeProvider.System, keys.Object, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered);
    }

    private static TenantDefinition Tenant(ClientSecurityProfile profile)
        => new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

    private static ClientInfo Client(string algorithm = SigningAlgorithms.None)
        => new(TestConstants.DefaultClientId) { IntrospectionSignedResponseAlgorithm = algorithm };

    private static EllipticCurveJsonWebKey Ec()
        => JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256);

    // RFC 9701 section 6, introspection_signed_response_alg: "The default, if omitted, is RS256"
    [Theory]
    [InlineData(SigningAlgorithms.None, SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.ES384, SigningAlgorithms.ES384)]
    public async Task WithoutAProfile_TheClientsAlgorithmOrRs256(string registered, string expected)
    {
        await Builder(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
                JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P384, SigningAlgorithms.ES384))
            .BuildAsync(Tenant(ClientSecurityProfile.None), Client(registered), new JsonObject());

        Assert.Equal(expected, _signed?.Header.Algorithm);
    }

    // The formatter is still handed the algorithm, so it refuses it as the tenant's missing key and logs it so
    [Theory]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.None, SigningAlgorithms.RS256)]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.PS384, SigningAlgorithms.PS384)]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.None, SigningAlgorithms.PS256)]
    public async Task ATenantWithoutTheSigningKey_IsTheFormattersRefusalAnsweredAsNotAcceptable(
        ClientSecurityProfile profile, string registered, string expected)
    {
        _formatted = new ClientJwtRefusal(ClientJwtRefusalCause.NoTenantSigningKey, "no signing key");

        var result = await Builder(JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P384, SigningAlgorithms.ES384))
            .BuildAsync(Tenant(profile), Client(registered), new JsonObject());

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<NotAcceptableError>(error);
        Assert.Equal(expected, _signed?.Header.Algorithm);
    }

    // FAPI 2.0 section 5.4.1 admits only PS256 and ES256, which would refuse the RS256 default
    [Theory]
    [InlineData(true, SigningAlgorithms.PS256)]
    [InlineData(false, SigningAlgorithms.ES256)]
    public async Task UnderAFapiProfile_TheFirstAdmittedAlgorithmAKeyProduces(bool rsa, string expected)
    {
        JsonWebKey key = rsa ? JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature) : Ec();

        await Builder(key).BuildAsync(Tenant(ClientSecurityProfile.Fapi2MessageSigning), Client(), new JsonObject());

        Assert.Equal(expected, _signed?.Header.Algorithm);
    }

    // No JSON fallback here: it would send the response in the clear to a client that registered it encrypted
    [Theory]
    [InlineData(ClientJwtRefusalCause.NoClientEncryptionKey)]
    [InlineData(ClientJwtRefusalCause.AlgorithmOutsideProfile)]
    public async Task AFormatterRefusal_IsTheBuildersResult(ClientJwtRefusalCause cause)
    {
        var refusal = new ClientJwtRefusal(cause, "cannot be issued");
        _formatted = refusal;

        var result = await Builder(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature))
            .BuildAsync(Tenant(ClientSecurityProfile.None), Client(), new JsonObject());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Same(refusal, error);
    }

    // RFC 9701 section 5; the JWT SHOULD NOT carry exp
    [Fact]
    public async Task TheJwt_CarriesWhatSection5Requires()
    {
        var tenant = Tenant(ClientSecurityProfile.None);

        await Builder(JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature))
            .BuildAsync(tenant, Client(), new JsonObject { [IntrospectionSuccess.Parameters.Active] = true });

        Assert.NotNull(_signed);
        Assert.Equal(JsonWebTokenTypes.TokenIntrospection, _signed.Header.Type);
        Assert.Equal(tenant.Issuer.OriginalString, _signed.Payload.Issuer);
        Assert.Equal([TestConstants.DefaultClientId], _signed.Payload.Audiences);
        Assert.NotNull(_signed.Payload.IssuedAt);
        Assert.Null(_signed.Payload.ExpiresAt);
        Assert.True(_signed.Payload[IanaClaimTypes.TokenIntrospection]![IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }
}
