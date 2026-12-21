// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// A dynamically registered client cannot declare a profile: which profile binds it is a server-side decision
public class SecurityProfileValidatorTests
{
    private static TenantDefinition TenantHolding(ClientSecurityProfile defaultSecurityProfile)
        => new TestIssuer { DefaultSecurityProfile = defaultSecurityProfile }.ToTenant();

    private static ClientRegistrationValidationContext CreateContext(string[][] responseTypes)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = responseTypes,

            // A method every profile admits: the default would make these response type cases fail for the wrong reason
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_NoServerProfileImplicitOnly_ShouldReturnNull()
    {
        var context = CreateContext([[ResponseTypes.IdToken]]);

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.None), context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_ServerDefaultFapi2CodeOnly_ShouldReturnNull()
    {
        var context = CreateContext([[ResponseTypes.Code]]);

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_ServerDefaultFapi2ImplicitOnly_ShouldReturnError()
    {
        var context = CreateContext([[ResponseTypes.IdToken]]);

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // A hybrid response type can never be used under the profile, so allowing it beside code is refused
    [Fact]
    public async Task ValidateAsync_ServerDefaultFapi2CodePlusHybrid_ShouldReturnError()
    {
        var context = CreateContext([[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.IdToken]]);

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    // FAPI 2.0 Security Profile section 5.3.2.2: the server "shall require the value of response_type described in
    // [RFC6749] to be code", so none beside code is refused
    [Fact]
    public async Task ValidateAsync_ServerDefaultFapi2CodePlusNone_ShouldReturnError()
    {
        var context = CreateContext([[ResponseTypes.Code], [ResponseTypes.None]]);

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // FAPI 2.0 section 5.3.2.2 binds response_type "for flows that use the authorization endpoint", and RFC 7591
    // section 2.1 correlates client credentials with no response type, so a registration without one passes
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, GrantTypes.ClientCredentials)]
    [InlineData(ClientSecurityProfile.Fapi2, null)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, GrantTypes.ClientCredentials)]
    public async Task ValidateAsync_Fapi_NoResponseTypes_ShouldReturnNull(ClientSecurityProfile profile, string? grantType)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            ResponseTypes = [],
            GrantTypes = grantType is null ? [] : [grantType],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        });

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(profile), context);

        Assert.Null(result);
    }

    // FAPI 2.0 Security Profile section 5.3.2.1: authorization servers "shall reject requests using the resource
    // owner password credentials grant"
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, true, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientSecurityProfile.Fapi2, false, null)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, true, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, true, null)]
    [InlineData(ClientSecurityProfile.None, true, null)]
    public async Task ValidateAsync_ThePasswordGrant_IsRefusedUnderFapi2(
        ClientSecurityProfile profile, bool password, string? expectedError)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            GrantTypes = password
                ? [GrantTypes.AuthorizationCode, GrantTypes.Password]
                : [GrantTypes.AuthorizationCode],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,

            // FAPI 1.0 Part 2 section 8.2 issues certificate-bound access tokens only, so the FAPI 1.0 Advanced row is
            // refused for nothing but what it is about
            TlsClientCertificateBoundAccessTokens = true,
        });

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(profile), context);

        Assert.Equal(expectedError, result?.Error);
    }

    // FAPI 2.0 section 5.3.2.1 and FAPI 1.0 Part 2 section 5.2.2 have the server "only issue sender-constrained
    // access tokens", and the FAPI CIBA profile section 5.2.2 has it "not support CIBA push mode"
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Push, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientSecurityProfile.Fapi2, BackchannelTokenDeliveryModes.Ping, null)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, BackchannelTokenDeliveryModes.Push, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, BackchannelTokenDeliveryModes.Push, ErrorCodes.InvalidClientMetadata)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, BackchannelTokenDeliveryModes.Ping, null)]
    [InlineData(ClientSecurityProfile.None, BackchannelTokenDeliveryModes.Push, null)]
    public async Task ValidateAsync_ThePushMode_IsRefusedUnderFapi(
        ClientSecurityProfile profile, string deliveryMode, string? expectedError)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            ResponseTypes = [],
            GrantTypes = [GrantTypes.Ciba],
            BackChannelTokenDeliveryMode = deliveryMode,
            BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba"),

            // A key-based method certificate-bound tokens come with, which every FAPI profile admits
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
        });

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(profile), context);

        Assert.Equal(expectedError, result?.Error);
    }

    // An algorithm is judged only where the client can be issued the JWT it signs: client credentials gets no ID
    // token or authorization response, while a CIBA client gets ID tokens at the token endpoint
    [Theory]
    [InlineData(GrantTypes.ClientCredentials, SigningAlgorithms.RS256, SigningAlgorithms.RS256, null)]
    [InlineData(GrantTypes.Ciba, SigningAlgorithms.RS256, null, ErrorCodes.InvalidClientMetadata)]
    [InlineData(GrantTypes.Ciba, null, SigningAlgorithms.RS256, null)]
    public async Task ValidateAsync_Fapi2_NoResponseTypes_JudgesOnlyTheJwtsTheClientIsIssued(
        string grantType, string? idTokenAlgorithm, string? authorizationResponseAlgorithm, string? expectedError)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            ResponseTypes = [],
            GrantTypes = [grantType],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdTokenSignedResponseAlg = idTokenAlgorithm,
            AuthorizationSignedResponseAlg = authorizationResponseAlgorithm,
        });

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Equal(expectedError, result?.Error);
    }

    // A back-channel logout token, signed with the ID token's algorithm, can still reach a session the client joined
    // before its registration changed
    [Fact]
    public async Task ValidateAsync_Fapi2_NoResponseTypesButBackChannelLogout_JudgesTheIdToken()
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            BackChannelLogoutUri = new Uri("https://client.example.com/logout"),
            ResponseTypes = [],
            GrantTypes = [GrantTypes.ClientCredentials],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdTokenSignedResponseAlg = SigningAlgorithms.RS256,
        });

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // With a redirect URI an authorization error response can still be sent, which a JWT response mode signs
    [Fact]
    public async Task ValidateAsync_Fapi2_NoResponseTypesButARedirectUri_JudgesTheAuthorizationResponse()
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [],
            GrantTypes = [GrantTypes.ClientCredentials],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AuthorizationSignedResponseAlg = SigningAlgorithms.RS256,
        });

        var result = await new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // OpenID Connect Core 1.0 section 5.3.2: an encrypted userinfo response is a JWT, so naming none for its
    // signature is refused under FAPI 1.0 Part 2 section 8.6, while an unnamed one is given later
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, SigningAlgorithms.None, false)]
    [InlineData(null, SigningAlgorithms.None, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, null, true)]
    public async Task ValidateAsync_Fapi1Advanced_AnEncryptedUserInfoSignedWithNone_IsRefused(
        string? encryption, string? signature, bool accepted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            TlsClientCertificateBoundAccessTokens = true,
            UserInfoEncryptedResponseAlg = encryption,
            UserInfoSignedResponseAlg = signature,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        Assert.Equal(accepted ? null : ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // FAPI 1.0 Part 2 section 8.6 admits only PS256 and ES256 signatures
    [Theory]
    [InlineData(SigningAlgorithms.RS256, false)]
    [InlineData(SigningAlgorithms.PS256, true)]
    [InlineData(null, true)]
    public async Task ValidateAsync_Fapi1Advanced_IdTokenSigningAlgorithm(string? algorithm, bool accepted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdTokenSignedResponseAlg = algorithm,
            TlsClientCertificateBoundAccessTokens = true,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        if (accepted)
            Assert.Null(result);
        else
            Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // RS256 here would register a client that can never sign acceptably under FAPI 1.0 Advanced
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task ValidateAsync_Fapi1Advanced_WhatTheClientSignsWith(bool requestObject, bool assertion)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            RequestObjectSigningAlg = requestObject ? SigningAlgorithms.RS256 : null,
            TokenEndpointAuthSigningAlg = assertion ? SigningAlgorithms.RS256 : null,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // RFC 7591 section 3.2.2 names invalid_redirect_uri for a refused redirect URI
    [Fact]
    public async Task ValidateAsync_Fapi1Advanced_AnHttpRedirectUri_IsRefused()
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [new System.Uri("http://127.0.0.1:8080/cb")],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        Assert.Equal(ErrorCodes.InvalidRedirectUri, result?.Error);
    }

    [Fact]
    public async Task ValidateAsync_Fapi1Advanced_Rsa1_5Encryption_IsRefused()
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdTokenEncryptedResponseAlg = EncryptionAlgorithms.KeyManagement.Rsa1_5,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    [Fact]
    public async Task ValidateAsync_Fapi1Advanced_AnHttpJwksUri_IsRefused()
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            JwksUri = new System.Uri("http://client.example.com/jwks"),
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        Assert.Equal(ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // FAPI 1.0 Part 2 section 8.2 has access tokens sender-constrained via MTLS only, so asking for DPoP
    // (RFC 9449 section 5.2) or being bindable to no certificate (RFC 8705 section 3) is refused
    [Theory]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, true, true, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false, false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false, true, true)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, false, true)]
    public async Task ValidateAsync_Fapi1Advanced_TokensItCannotBeIssued_AreRefused(
        string method, bool dpop, bool certificateBound, bool accepted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = method,
            IdTokenSignedResponseAlg = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlg = SigningAlgorithms.PS256,
            DpopBoundAccessTokens = dpop,
            TlsClientCertificateBoundAccessTokens = certificateBound,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi1Advanced), context);

        Assert.Equal(accepted ? null : ErrorCodes.InvalidClientMetadata, result?.Error);
    }
    // FAPI 2.0 section 5.4.2: "any server providing a jwks_uri endpoint shall only serve the jwks_uri endpoint over
    // TLS"
    [Theory]
    [InlineData("http://client.example.com/jwks", false)]
    [InlineData("https://client.example.com/jwks", true)]
    public async Task ValidateAsync_Fapi2_AJwksUriNotServedOverTls_IsRefused(string jwksUri, bool accepted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdTokenSignedResponseAlg = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlg = SigningAlgorithms.PS256,
            JwksUri = new System.Uri(jwksUri),
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Equal(accepted ? null : ErrorCodes.InvalidClientMetadata, result?.Error);
    }
    // FAPI 2.0 section 5.4.1 has the server "adhere to [RFC8725]", whose section 3.2 says "Avoid all RSA-PKCS1 v1.5
    // encryption algorithms"
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    public async Task ValidateAsync_Fapi2_Rsa1_5Encryption_IsRefused(string keyManagement, bool accepted)
    {
        var context = new ClientRegistrationValidationContext(new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ResponseTypes = [[ResponseTypes.Code]],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            IdTokenSignedResponseAlg = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlg = SigningAlgorithms.PS256,
            IdTokenEncryptedResponseAlg = keyManagement,
        });

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.Fapi2), context);

        Assert.Equal(accepted ? null : ErrorCodes.InvalidClientMetadata, result?.Error);
    }

    // An update is judged under the stored client's profile, which tightens the tenant's, as startup and
    // authentication judge it
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, ErrorCodes.InvalidClientMetadata)]
    [InlineData(null, null)]
    public async Task AnUpdate_IsJudgedUnderTheStoredClientsOwnProfile(
        ClientSecurityProfile? ownProfile,
        string? expectedError)
    {
        var context = CreateContext([[ResponseTypes.IdToken]]) with
        {
            Operation = DynamicClientOperation.Update,
            StoredClient = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = ownProfile },
        };

        var result = await new SecurityProfileValidator()
            .ValidateAsync(TenantHolding(ClientSecurityProfile.None), context);

        Assert.Equal(expectedError, result?.Error);
    }

    // An update without the stored client means the pipeline lacks the step that finds it, so it fails loudly
    // rather than being judged under the tenant's profile alone
    [Fact]
    public async Task AnUpdateWithoutItsStoredClient_Throws()
    {
        var context = CreateContext([[ResponseTypes.Code]]) with { Operation = DynamicClientOperation.Update };

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => new SecurityProfileValidator().ValidateAsync(TenantHolding(ClientSecurityProfile.None), context));
    }
}
