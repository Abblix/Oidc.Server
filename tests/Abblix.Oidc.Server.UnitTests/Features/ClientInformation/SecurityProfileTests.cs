// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientInformation;

public class SecurityProfileTests
{
    private static TenantDefinition Tenant(ClientSecurityProfile defaultProfile, params ClientInfo[] clients) => new()
    {
        Id = "acme",
        Issuer = TestConstants.DefaultIssuer,
        DefaultSecurityProfile = defaultProfile,
        Clients = clients,
    };

    private static List<TenantRefusal> Check(TenantDefinition tenant)
        => new SecurityProfileCheck().Check([tenant], new OidcOptions()).ToList();

    [Fact]
    public void Resolve_None_RequiresNothing()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.None);

        Assert.False(requirements.RequirePkce);
        Assert.False(requirements.RequireS256CodeChallenge);
        Assert.False(requirements.RequirePushedAuthorizationRequests);
        Assert.False(requirements.RequireSenderConstrainedTokens);
        Assert.False(requirements.RequireCodeResponseTypeOnly);
        Assert.False(requirements.RequireRedirectUriParameter);
        Assert.False(requirements.RequireStrictRequestObjectProcessing);
        Assert.Null(requirements.MaxRequestObjectLifetime);
    }

    [Fact]
    public void Resolve_Fapi2_RequiresTheWholeBundle()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2);

        Assert.True(requirements.RequirePkce);
        Assert.True(requirements.RequireS256CodeChallenge);
        Assert.True(requirements.RequirePushedAuthorizationRequests);
        Assert.True(requirements.RequireSenderConstrainedTokens);
        Assert.True(requirements.RequireCodeResponseTypeOnly);
        Assert.True(requirements.RequireRedirectUriParameter);
        Assert.True(requirements.RequireStrictRequestObjectProcessing);

        // The request object rules of FAPI 2.0 Message Signing section 5.3.1 belong to that profile
        Assert.Null(requirements.MaxRequestObjectLifetime);
        Assert.False(requirements.RequireSignedRequestObject);
        Assert.Null(requirements.SignedAuthorizationResponseModes);
        Assert.False(requirements.RequireIssuerAudienceInRequestObject);
        Assert.False(requirements.RequireNonceWithOpenIdScope);
        Assert.False(requirements.RequireStateWithoutOpenIdScope);
        Assert.True(requirements.RequireFapiSigningAlgorithms);
    }

    [Fact]
    public void Resolve_Fapi1Advanced_RequiresWhatSection522Requires()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced);

        Assert.True(requirements.RequireSignedRequestObject);
        Assert.True(requirements.RequireStrictRequestObjectProcessing);
        Assert.Equal(TimeSpan.FromMinutes(60), requirements.MaxRequestObjectLifetime);
        Assert.True(requirements.RequireSenderConstrainedTokens);
        Assert.True(requirements.RequireConfidentialClient);
        Assert.True(requirements.RequireKeyBasedClientAuthentication);
        Assert.Same(SecurityProfileRequirements.LiteralJwtResponseMode, requirements.SignedAuthorizationResponseModes);
        Assert.True(requirements.RequireIssuerAudienceInRequestObject);
        Assert.True(requirements.RequireNonceWithOpenIdScope);
        Assert.True(requirements.RequireStateWithoutOpenIdScope);
        Assert.True(requirements.RequirePkceWithPushedRequests);
        Assert.True(requirements.RequireExactHttpsRedirectUris);
        Assert.True(requirements.RequireRedirectUriParameter);
        Assert.True(requirements.ForbidRsa1_5KeyManagement);
        Assert.True(requirements.RequireHttpsJwksUri);
        Assert.True(requirements.RequireCertificateBoundTokens);
        Assert.True(requirements.RequireFapiSigningAlgorithms);
    }

    [Fact]
    public void Resolve_Fapi1Advanced_DemandsNoFapi2OnlyControl()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced);

        Assert.False(requirements.RequireCodeResponseTypeOnly);
        Assert.False(requirements.RequirePushedAuthorizationRequests);
        Assert.False(requirements.RequirePkce);
        Assert.False(requirements.RequireS256CodeChallenge);
        Assert.False(requirements.RequireStringAudienceInClientAssertion);
        Assert.False(requirements.ForbidRefreshTokenRotation);
        Assert.Null(requirements.MaxClockSkew);
        Assert.Equal(
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.None).DefaultClockSkew,
            requirements.DefaultClockSkew);
    }

    // Equality with either bundle cannot show this: the combination is neither.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, ClientSecurityProfile.Fapi1Advanced)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, ClientSecurityProfile.Fapi2)]
    public void For_TwoFapiProfiles_CarryTheControlsOfEach(
        ClientSecurityProfile clientProfile,
        ClientSecurityProfile defaultProfile)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = clientProfile };

        var requirements = SecurityProfileRequirements.For(client, defaultProfile);

        Assert.True(requirements.RequireSignedRequestObject);
        Assert.True(requirements.RequireCodeResponseTypeOnly);
        Assert.Same(SecurityProfileRequirements.LiteralJwtResponseMode, requirements.SignedAuthorizationResponseModes);
        Assert.True(requirements.RequireIssuerAudienceInRequestObject);
        Assert.True(requirements.RequireNonceWithOpenIdScope);
        Assert.True(requirements.RequireFapiSigningAlgorithms);
        Assert.True(requirements.RequireStringAudienceInClientAssertion);
        Assert.Equal(ClockSkew.Fapi2Ceiling, requirements.MaxClockSkew);
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, 0)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, 0)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, 1)]
    [InlineData(ClientAuthenticationMethods.None, 2)]
    public void FindViolations_Fapi1Advanced_HybridClient(string method, int expected)
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code, ResponseTypes.IdToken]],
            method,
            ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced));

        Assert.Equal(expected, violations.Count);
    }

    [Theory]
    // The rows under an empty default rule out a resolver that answers the strictest bundle whatever it is asked,
    // or one that answers the default's.
    [InlineData(null, ClientSecurityProfile.None, ClientSecurityProfile.None)]
    [InlineData(null, ClientSecurityProfile.Fapi2, ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientSecurityProfile.None, ClientSecurityProfile.Fapi2)]
    [InlineData(null, ClientSecurityProfile.Fapi1Advanced, ClientSecurityProfile.Fapi1Advanced)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi1Advanced, ClientSecurityProfile.Fapi1Advanced)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, ClientSecurityProfile.None, ClientSecurityProfile.Fapi1Advanced)]
    public void For_TakesTheFloorAndWhateverTheClientAddsToIt(
        ClientSecurityProfile? clientProfile,
        ClientSecurityProfile defaultProfile,
        ClientSecurityProfile expected)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = clientProfile };

        Assert.Equal(
            SecurityProfileRequirements.Resolve(expected),
            SecurityProfileRequirements.For(client, defaultProfile));
    }

    [Fact]
    public void For_UnsetClientInheritsServerDefault()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId);

        var requirements = SecurityProfileRequirements.For(client, ClientSecurityProfile.Fapi2);

        Assert.True(requirements.RequireSenderConstrainedTokens);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint, 1)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.AllowArray, 1)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.TokenEndpoint, 1)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer, 0)]
    [InlineData(ClientSecurityProfile.Fapi2, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.PushedAuthorizationRequestEndpoint, 1)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.PushedAuthorizationRequestEndpoint, 0)]
    [InlineData(ClientSecurityProfile.None, ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint | ClientAssertionAudiences.AllowArray, 0)]
    public void FindViolations_AssertionAudiencesBeyondTheIssuer_AreAViolationUnderFapi2Only(
        ClientSecurityProfile profile, ClientAssertionAudiences assertionAudiences, int expected)
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences,
            SecurityProfileRequirements.Resolve(profile));

        Assert.Equal(expected, violations.Count);
    }

    [Fact]
    public void FindViolations_Fapi2CodeOnly_NoViolations()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        Assert.Empty(violations);
    }

    [Fact]
    public void FindViolations_Fapi2CodeOnlyNonCanonicalCasing_NoViolations()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [["Code"]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        Assert.Empty(violations);
    }

    [Fact]
    public void FindViolations_Fapi2ImplicitOnly_FlagsMissingCodeAndImplicit()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.IdToken]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        Assert.Equal(2, violations.Count);
    }

    [Fact]
    public void FindViolations_Fapi2CodePlusHybrid_FlagsHybridOnly()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.IdToken]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        // code is allowed, so only the implicit/hybrid violation remains.
        Assert.Single(violations);
    }

    // FAPI 2.0 Security Profile section 5.3.2.2 requires response_type code, so registering none beside it counts.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    public void FindViolations_Fapi2CodePlusNone_FlagsNone(ClientSecurityProfile profile)
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code], [ResponseTypes.None]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(profile));

        Assert.Single(violations);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    public void FindGrantTypeViolations_Fapi2_NamesThePasswordGrant(ClientSecurityProfile profile)
    {
        var requirements = SecurityProfileRequirements.Resolve(profile);

        Assert.Single(SecurityProfileConsistency.FindGrantTypeViolations(
            [GrantTypes.AuthorizationCode, GrantTypes.Password], requirements));
        Assert.Empty(SecurityProfileConsistency.FindGrantTypeViolations([GrantTypes.AuthorizationCode], requirements));
    }

    [Fact]
    public void FindGrantTypeViolations_Fapi2_NamesThePasswordGrantInAnyCase()
        => Assert.Single(SecurityProfileConsistency.FindGrantTypeViolations(
            [GrantTypes.Password.ToUpperInvariant()], SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2)));

    // FAPI 1.0 Part 1 and Part 2 name no grant type, so the password grant is left alone.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    public void FindGrantTypeViolations_OutsideFapi2_LeavesThePasswordGrant(ClientSecurityProfile profile)
        => Assert.Empty(SecurityProfileConsistency.FindGrantTypeViolations(
            [GrantTypes.AuthorizationCode, GrantTypes.Password], SecurityProfileRequirements.Resolve(profile)));

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, null, true)]
    [InlineData(ClientSecurityProfile.Fapi2, null, false)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, true)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, false)]
    public void Check_Fapi2ClientConfiguredForThePasswordGrant_Refuses(
        ClientSecurityProfile tenantProfile,
        ClientSecurityProfile? clientProfile,
        bool password)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            SecurityProfile = clientProfile,
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedGrantTypes = password
                ? [GrantTypes.AuthorizationCode, GrantTypes.Password]
                : [GrantTypes.AuthorizationCode],
            AllowedResponseTypes = [[ResponseTypes.Code]],
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };

        Assert.Equal(password, Check(Tenant(tenantProfile, client)).Count > 0);
    }

    // A push client gets tokens with no token request to bind them to; FAPI CIBA section 5.2.2 forbids the mode.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    public void FindTokenDeliveryViolations_Fapi_NamesThePushMode(ClientSecurityProfile profile)
    {
        var requirements = SecurityProfileRequirements.Resolve(profile);

        Assert.Single(SecurityProfileConsistency.FindTokenDeliveryViolations(
            BackchannelTokenDeliveryModes.Push, requirements));
        Assert.Empty(SecurityProfileConsistency.FindTokenDeliveryViolations(
            BackchannelTokenDeliveryModes.Poll, requirements));
        Assert.Empty(SecurityProfileConsistency.FindTokenDeliveryViolations(
            BackchannelTokenDeliveryModes.Ping, requirements));
        Assert.Empty(SecurityProfileConsistency.FindTokenDeliveryViolations(null, requirements));
    }

    [Fact]
    public void FindTokenDeliveryViolations_NoProfile_LeavesThePushMode()
        => Assert.Empty(SecurityProfileConsistency.FindTokenDeliveryViolations(
            BackchannelTokenDeliveryModes.Push, SecurityProfileRequirements.Resolve(ClientSecurityProfile.None)));

    // The client passes every FAPI rule but the delivery mode.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, null, true)]
    [InlineData(ClientSecurityProfile.Fapi2, null, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null, true)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null, false)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, true)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2, false)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi1Advanced, true)]
    public void Check_FapiClientInThePushMode_Refuses(
        ClientSecurityProfile tenantProfile,
        ClientSecurityProfile? clientProfile,
        bool push)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            SecurityProfile = clientProfile,
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            AllowedGrantTypes = [GrantTypes.Ciba],
            AllowedResponseTypes = [],
            BackChannelTokenDeliveryMode = push ? BackchannelTokenDeliveryModes.Push : BackchannelTokenDeliveryModes.Ping,
            BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba"),
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };

        Assert.Equal(push, Check(Tenant(tenantProfile, client)).Count > 0);
    }

    [Fact]
    public void Check_UnprofiledClientInThePushMode_Starts()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            AllowedGrantTypes = [GrantTypes.Ciba],
            AllowedResponseTypes = [],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
            BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba"),
        };

        Assert.Empty(Check(Tenant(ClientSecurityProfile.None, client)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Check_Fapi2ClientRegisteredForNone_Refuses(bool none)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedResponseTypes = none ? [[ResponseTypes.Code], [ResponseTypes.None]] : [[ResponseTypes.Code]],
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };

        Assert.Equal(none, Check(Tenant(ClientSecurityProfile.Fapi2, client)).Count > 0);
    }

    // With empty response_types a client never uses the authorization endpoint (RFC 7591 section 2).
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning)]
    // The control: FAPI 1.0 Advanced never held a client to the code-only rule, so this row passes with or without it
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    public void FindViolations_NoResponseTypes_NoViolations(ClientSecurityProfile profile)
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(profile));

        Assert.Empty(violations);
    }

    [Fact]
    public void Check_Fapi2_AdmitsClientsThatNeverUseTheAuthorizationEndpoint()
    {
        // No JWT reaches these clients, so their RS256 defaults are not judged: unset grant types mean the code
        // grant, whose code only the authorization endpoint, closed to them, hands out.
        var resourceServer = new ClientInfo("resource-server")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedGrantTypes = [],
            AllowedResponseTypes = [],
        };
        var defaultGrants = new ClientInfo("default-grants")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedResponseTypes = [],
        };
        var machine = new ClientInfo("machine")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            AllowedResponseTypes = [],
        };
        var hybrid = new ClientInfo("hybrid")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken]],
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
        };

        Assert.Empty(Check(Tenant(ClientSecurityProfile.Fapi2, resourceServer, defaultGrants, machine)));

        var refusals = Check(Tenant(ClientSecurityProfile.Fapi2, resourceServer, defaultGrants, machine, hybrid));
        Assert.NotEmpty(refusals);
        Assert.All(refusals, refusal => Assert.Contains("Client 'hybrid'", refusal.Message));
    }

    [Fact]
    public void FindViolations_NoProfile_NeverFlags()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.IdToken]],
            ClientAuthenticationMethods.PrivateKeyJwt,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.None));

        Assert.Empty(violations);
    }

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(false, false, true)]
    [InlineData(false, true, false)]
    public void Check_Fapi1Advanced_AClientNoCertificateBoundTokenServes_Refuses(
        bool requireDPoP, bool certificateBound, bool refused)
    {
        var client = new ClientInfo("fapi1")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            AllowedResponseTypes = [[ResponseTypes.Code]],
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            RequireDPoP = requireDPoP,
            TlsClientCertificateBoundAccessTokens = certificateBound,
        };

        Assert.Equal(refused, Check(Tenant(ClientSecurityProfile.Fapi1Advanced, client)).Count > 0);
    }

    [Fact]
    public void Check_ConsistentFapi2Client_Passes()
    {
        var tenant = Tenant(
            ClientSecurityProfile.None,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.Fapi2,
                AllowedResponseTypes = [[ResponseTypes.Code]],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
                // FAPI 2.0 section 5.4.1 admits no RS256 in what the server signs for the client
                IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
                AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            });

        Assert.Empty(Check(tenant));
    }

    [Fact]
    public void Check_InconsistentFapi2Client_Refuses()
    {
        var tenant = Tenant(
            ClientSecurityProfile.None,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.Fapi2,
                AllowedResponseTypes = [[ResponseTypes.IdToken]],
            });

        var refusals = Check(tenant);

        Assert.NotEmpty(refusals);
        Assert.All(refusals, refusal => Assert.Equal("acme", Assert.Single(refusal.TenantIds)));
    }

    [Fact]
    public void Check_UnprofiledClientWithHybrid_Passes()
    {
        var tenant = Tenant(
            ClientSecurityProfile.None,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken]],
            });

        Assert.Empty(Check(tenant));
    }

    // Without the floor here the client keeps a shared secret while the profile turns rotation off.
    [Fact]
    public void Check_TenantDefaultFapi2_ClientNamesNoneAndUsesASharedSecret_Refuses()
    {
        var tenant = Tenant(
            ClientSecurityProfile.Fapi2,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.None,
                AllowedResponseTypes = [[ResponseTypes.Code]],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            });

        Assert.Contains(Check(tenant), refusal => refusal.Message.Contains("private key JWT"));
    }

    // A shared-secret client is still confidential, so only this one exercises the confidential-client rule.
    [Fact]
    public void Check_TenantDefaultFapi2_ClientNamesNoneAndAuthenticatesWithNothing_Refuses()
    {
        var tenant = Tenant(
            ClientSecurityProfile.Fapi2,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.None,
                AllowedResponseTypes = [[ResponseTypes.Code]],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
            });

        Assert.Contains(Check(tenant), refusal => refusal.Message.Contains("confidential clients only"));
    }

    [Fact]
    public void Check_NoTenantDefault_ClientNamesNoneAndUsesASharedSecret_Passes()
    {
        var tenant = Tenant(
            ClientSecurityProfile.None,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.None,
                AllowedResponseTypes = [[ResponseTypes.Code]],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            });

        Assert.Empty(Check(tenant));
    }

    [Fact]
    public void Check_TenantDefaultFapi2_UnprofiledHybrid_Refuses()
    {
        var tenant = Tenant(
            ClientSecurityProfile.Fapi2,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken]],
            });

        Assert.NotEmpty(Check(tenant));
    }

    [Fact]
    public void Check_ExplicitNoneUnderTenantDefault_StillRefuses()
    {
        var tenant = Tenant(
            ClientSecurityProfile.Fapi2,
            new ClientInfo(TestConstants.DefaultClientId)
            {
                SecurityProfile = ClientSecurityProfile.None,
                AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken]],
            });

        Assert.NotEmpty(Check(tenant));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, true)]
    [InlineData(ClientSecurityProfile.None, false)]
    public void Check_TokenEndpointAudienceException_IsRefusedUnderFapi2Only(ClientSecurityProfile profile, bool refused)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            ClientAssertionAudiences = ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint,
        };

        var refusals = Check(Tenant(profile, client));

        Assert.Equal(refused, refusals.Count > 0);
    }

    [Fact]
    public void Check_EachTenantHoldsItsClientsToItsOwnDefault()
    {
        var hybrid = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken]],
        };
        var strict = Tenant(ClientSecurityProfile.Fapi2, hybrid);
        var lenient = new TenantDefinition
        {
            Id = "globex",
            Issuer = new Uri("https://globex.example.com"),
            Clients = [hybrid],
        };

        var refusals = new SecurityProfileCheck().Check([strict, lenient], new OidcOptions()).ToList();

        Assert.NotEmpty(refusals);
        Assert.All(refusals, refusal => Assert.Equal("acme", Assert.Single(refusal.TenantIds)));
    }

    [Fact]
    public void FindViolations_Fapi2PublicClient_Violation()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code]],
            ClientAuthenticationMethods.None,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        Assert.Contains(violations, violation => violation.Contains("confidential clients only"));
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt)]
    public void FindViolations_Fapi2SharedSecretAuthentication_Violation(string method)
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code]],
            method,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        Assert.Contains(violations, violation => violation.Contains("mutual TLS or a private key JWT"));
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt)]
    public void FindViolations_Fapi2KeyBasedAuthentication_NoViolations(string method)
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code]],
            method,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2));

        Assert.Empty(violations);
    }

    [Fact]
    public void FindViolations_NoProfilePublicClient_NoViolations()
    {
        var violations = SecurityProfileConsistency.FindViolations(
            [[ResponseTypes.Code]],
            ClientAuthenticationMethods.None,
            assertionAudiences: ClientAssertionAudiences.Issuer,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.None));

        Assert.Empty(violations);
    }

    // FAPI 2.0 section 5.3.2.1 forbids refresh token rotation: the one requirement that removes a control.
    [Fact]
    public void Fapi2_ForbidsRefreshTokenRotation()
    {
        Assert.True(SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2)
            .ForbidRefreshTokenRotation);
    }

    // Dropping rotation is sound only because the same profile demands the two controls standing in for it.
    [Fact]
    public void FindUnreplacedRelaxations_ShippedProfiles_None()
    {
        Assert.Empty(SecurityProfileRequirements.FindUnreplacedRelaxations());
    }

    [Fact]
    public void Fapi2_CarriesTheRemainingRequirements()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2);

        Assert.True(requirements.RequireConfidentialClient);
        Assert.True(requirements.RequireKeyBasedClientAuthentication);
        Assert.True(requirements.RequireStringAudienceInClientAssertion);
    }
    // The shipped profiles are all sound, so the broken pair has to be passed in by hand.
    [Fact]
    public void FindUnreplacedRelaxations_RotationDroppedWithNoReplacement_NamesBothControls()
    {
        var violations = SecurityProfileRequirements.FindUnreplacedRelaxations(
            [("Unpaid", new SecurityProfileRequirements { ForbidRefreshTokenRotation = true })]);

        Assert.Equal(2, violations.Count);
        Assert.Contains(violations, v => v.Contains("confidential client"));
        Assert.Contains(violations, v => v.Contains("sender-constrained token"));
    }

    [Theory]
    [InlineData(true, false, "sender-constrained token")]
    [InlineData(false, true, "confidential client")]
    public void FindUnreplacedRelaxations_OneControlMissing_NamesThatControlAlone(
        bool confidential, bool senderConstrained, string expected)
    {
        var violations = SecurityProfileRequirements.FindUnreplacedRelaxations(
        [
            ("Half", new SecurityProfileRequirements
            {
                ForbidRefreshTokenRotation = true,
                RequireConfidentialClient = confidential,
                RequireSenderConstrainedTokens = senderConstrained,
            }),
        ]);

        Assert.Single(violations);
        Assert.Contains(expected, violations[0]);
    }

    [Fact]
    public void RelaxationsValidator_ShippedProfiles_Succeeds()
    {
        Assert.True(new SecurityProfileRelaxationsValidator().Validate(null, new OidcOptions()).Succeeded);
    }

    // The configuration binder takes an out-of-range number as it stands; only an unknown name throws.
    [Fact]
    public void Check_UndefinedDefaultProfile_Refuses()
    {
        // With a client on the tenant, because the case this check is for is a tenant that HAS clients
        // inheriting the default, and each of them must be named without the walk resolving the value.
        var tenant = Tenant(
            (ClientSecurityProfile)7,
            new ClientInfo("client-1")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            });

        Assert.Contains(Check(tenant), refusal => refusal.Message.Contains("DefaultSecurityProfile"));
    }

    [Fact]
    public void Check_UndefinedClientProfile_Refuses()
    {
        var tenant = Tenant(
            ClientSecurityProfile.None,
            new ClientInfo("client-1")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
                SecurityProfile = (ClientSecurityProfile)9,
            });

        Assert.Contains(Check(tenant), refusal => refusal.Message.Contains("client-1"));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced)]
    public void Check_DefinedProfile_Passes(ClientSecurityProfile profile)
    {
        Assert.Empty(Check(Tenant(profile)));
    }

    // Readers of the bundle serve live requests, so an undefined value must not throw.
    [Theory]
    [InlineData(7)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public void Resolve_UndefinedProfile_FailsClosedInsteadOfThrowing(int value)
    {
        var requirements = SecurityProfileRequirements.Resolve((ClientSecurityProfile)value);

        Assert.True(requirements.RequirePkce);
        Assert.True(requirements.RequireS256CodeChallenge);
        Assert.True(requirements.RequirePushedAuthorizationRequests);
        Assert.True(requirements.RequireSenderConstrainedTokens);
        Assert.True(requirements.RequireCodeResponseTypeOnly);
        Assert.True(requirements.RequireStrictRequestObjectProcessing);
        Assert.True(requirements.RequireConfidentialClient);
        Assert.True(requirements.RequireKeyBasedClientAuthentication);
        Assert.True(requirements.RequireStringAudienceInClientAssertion);
    }

    [Fact]
    public void Resolve_UndefinedProfile_DoesNotDropRefreshTokenRotation()
    {
        Assert.False(SecurityProfileRequirements.Resolve((ClientSecurityProfile)7)
            .ForbidRefreshTokenRotation);
    }

    // Every shipped value has a bundle, so the missing one has to be passed in.
    [Fact]
    public void Resolve_DefinedProfileWithNoBundle_Throws()
    {
        var error = Assert.Throws<InvalidOperationException>(
            () => SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2, declared: null));

        Assert.Contains(nameof(ClientSecurityProfile.Fapi2), error.Message);
    }

    [Fact]
    public void Resolve_DefinedProfileWithABundle_ReturnsIt()
    {
        var declared = new SecurityProfileRequirements { RequirePkce = true };

        Assert.Same(
            declared,
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.None, declared));
    }

    [Fact]
    public void Resolve_EveryShippedProfile_Resolves()
    {
        foreach (var profile in Enum.GetValues<ClientSecurityProfile>())
        {
            Assert.NotNull(SecurityProfileRequirements.Resolve(profile));
        }
    }

    [Fact]
    public void For_ClientWithAnUndefinedProfile_FailsClosed()
    {
        var client = new ClientInfo("stored") { SecurityProfile = (ClientSecurityProfile)7 };

        var requirements = SecurityProfileRequirements.For(client, ClientSecurityProfile.None);

        Assert.True(requirements.RequirePkce);
        Assert.True(requirements.RequireConfidentialClient);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.PS256, true)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.ES256, true)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.RS256, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.PS384, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.None, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null, false)]
    [InlineData(ClientSecurityProfile.None, SigningAlgorithms.RS256, true)]
    public void PermitsSigningAlgorithm_AdmitsWhatSection86Names(
        ClientSecurityProfile profile, string? algorithm, bool permitted)
    {
        Assert.Equal(permitted, SecurityProfileRequirements.Resolve(profile).PermitsSigningAlgorithm(algorithm));
    }

    [Fact]
    public void FindSigningAlgorithmViolations_Fapi1Advanced_NamesEachAlgorithmOutsideTheList()
    {
        var defaults = new ClientInfo(TestConstants.DefaultClientId);
        var everyOneRs256 = new ClientInfo(TestConstants.DefaultClientId)
        {
            LogoutTokenSignedResponseAlgorithm = SigningAlgorithms.RS256,
            UserInfoSignedResponseAlgorithm = SigningAlgorithms.RS256,
            IntrospectionSignedResponseAlgorithm = SigningAlgorithms.RS256,
        };
        var conformant = new ClientInfo(TestConstants.DefaultClientId)
        {
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.ES256,
        };
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced);

        Assert.Equal(2, SecurityProfileConsistency.FindSigningAlgorithmViolations(defaults, requirements).Count);
        Assert.Equal(5, SecurityProfileConsistency.FindSigningAlgorithmViolations(everyOneRs256, requirements).Count);
        Assert.Empty(SecurityProfileConsistency.FindSigningAlgorithmViolations(conformant, requirements));
        Assert.Empty(SecurityProfileConsistency.FindSigningAlgorithmViolations(
            everyOneRs256, SecurityProfileRequirements.Resolve(ClientSecurityProfile.None)));
    }

    // An algorithm is judged only where its JWT can be issued. A refresh token outlives the response type
    // it was issued under, so that grant still yields an ID token.
    [Theory]
    [InlineData(new string[0], 0)]
    [InlineData(new[] { GrantTypes.AuthorizationCode }, 0)]
    [InlineData(new[] { GrantTypes.ClientCredentials }, 0)]
    [InlineData(new[] { GrantTypes.TokenExchange }, 0)]
    [InlineData(new[] { GrantTypes.AuthorizationCode, GrantTypes.RefreshToken }, 1)]
    [InlineData(new[] { GrantTypes.Ciba }, 1)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization, GrantTypes.RefreshToken }, 1)]
    [InlineData(new[] { GrantTypes.Password }, 1)]
    [InlineData(new[] { GrantTypes.JwtBearer }, 1)]
    [InlineData(new[] { "urn:example:params:oauth:grant-type:host-defined" }, 1)]
    public void FindSigningAlgorithmViolations_NoResponseTypes_JudgesTheIdTokenOnlyForAGrantIssuingOne(
        string[] grantTypes, int expected)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedResponseTypes = [],
            AllowedGrantTypes = grantTypes,
        };

        var violations = SecurityProfileConsistency.FindSigningAlgorithmViolations(
            client, SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced));

        Assert.Equal(expected, violations.Count);
    }

    // A session joined while it had a response type can still bring it a logout token, signed like its ID token.
    [Fact]
    public void FindSigningAlgorithmViolations_NoResponseTypesButBackChannelLogout_JudgesTheIdToken()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedResponseTypes = [],
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            BackChannelLogout = new BackChannelLogoutOptions(new Uri("https://client.example.com/logout")),
        };

        var violations = SecurityProfileConsistency.FindSigningAlgorithmViolations(
            client, SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced));

        Assert.Single(violations);
    }

    // It can still be sent an authorization error response, which a JWT response mode signs.
    [Fact]
    public void FindSigningAlgorithmViolations_NoResponseTypesButARedirectUri_JudgesTheAuthorizationResponse()
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedResponseTypes = [],
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            RedirectUris = [new Uri("https://client.example.com/cb")],
        };

        var violations = SecurityProfileConsistency.FindSigningAlgorithmViolations(
            client, SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced));

        Assert.Single(violations);
    }

    // Response type none still joins the user's session, which a logout token signed this way ends.
    [Theory]
    [InlineData(ResponseTypes.Code)]
    [InlineData(ResponseTypes.None)]
    public void FindSigningAlgorithmViolations_AResponseType_JudgesBothAlgorithms(string responseType)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedResponseTypes = [[responseType]],
            AllowedGrantTypes = [],
        };

        Assert.Equal(2, SecurityProfileConsistency.FindSigningAlgorithmViolations(
            client, SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced)).Count);
    }

    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, 1)]
    [InlineData(null, 0)]
    public void FindSigningAlgorithmViolations_AnEncryptedUnsignedUserInfo_IsAnUnsignedJws(
        string? encryption, int violations)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            UserInfoEncryptedResponseAlgorithm = encryption,
        };

        var found = SecurityProfileConsistency.FindSigningAlgorithmViolations(
            client, SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced));

        Assert.Equal(violations, found.Count);
    }

    [Fact]
    public void Check_Fapi1AdvancedClientAtTheRs256Defaults_Refuses()
    {
        static ClientInfo Client() => new(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            TlsClientCertificateBoundAccessTokens = true,
        };
        var configured = Client();
        configured.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256;
        configured.AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256;

        Assert.NotEmpty(Check(Tenant(ClientSecurityProfile.Fapi1Advanced, Client())));
        Assert.Empty(Check(Tenant(ClientSecurityProfile.Fapi1Advanced, configured)));
    }

    // A request algorithm pinned to RS256 would be refused on every use, so the configuration is refused.
    [Fact]
    public void FindSigningAlgorithmViolations_Fapi1Advanced_NamesWhatTheClientIsPinnedToSign()
    {
        var pinned = new ClientInfo(TestConstants.DefaultClientId)
        {
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            RequestObjectSigningAlgorithm = SigningAlgorithms.RS256,
            TokenEndpointAuthSigningAlgorithm = SigningAlgorithms.RS256,
            BackChannelAuthenticationRequestSigningAlg = SigningAlgorithms.RS256,
        };

        Assert.Equal(3, SecurityProfileConsistency.FindSigningAlgorithmViolations(
            pinned, SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced)).Count);
    }

    // FAPI 1.0 Part 1 section 5.2.2 requires https redirect URIs, loopback ones included.
    [Fact]
    public void Check_Fapi1AdvancedClientWithAnHttpRedirectUri_Refuses()
    {
        static ClientInfo Client(string redirectUri) => new(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            TlsClientCertificateBoundAccessTokens = true,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            RedirectUris = [new Uri(redirectUri)],
        };

        Assert.NotEmpty(Check(Tenant(ClientSecurityProfile.Fapi1Advanced, Client("http://127.0.0.1:8080/cb"))));
        Assert.Empty(Check(Tenant(ClientSecurityProfile.Fapi1Advanced, Client("https://client.example.com/cb"))));
    }

    [Fact]
    public void FindEncryptionAlgorithmViolations_Fapi1Advanced_NamesEachRsa1_5()
    {
        static ClientInfo Client(string algorithm) => new(TestConstants.DefaultClientId)
        {
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            UserInfoSignedResponseAlgorithm = SigningAlgorithms.PS256,
            IdentityTokenEncryptedResponseAlgorithm = algorithm,
            UserInfoEncryptedResponseAlgorithm = algorithm,
            IntrospectionEncryptedResponseAlgorithm = algorithm,
            AuthorizationEncryptedResponseAlgorithm = algorithm,
            RequestObjectEncryptionAlgorithm = algorithm,
        };
        var fapi1 = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced);

        Assert.Equal(5, SecurityProfileConsistency.FindAlgorithmViolations(
            Client(EncryptionAlgorithms.KeyManagement.Rsa1_5), fapi1).Count);
        Assert.Empty(SecurityProfileConsistency.FindAlgorithmViolations(
            Client(EncryptionAlgorithms.KeyManagement.RsaOaep256), fapi1));
        Assert.Empty(SecurityProfileConsistency.FindAlgorithmViolations(
            Client(EncryptionAlgorithms.KeyManagement.Rsa1_5),
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.None)));
    }

    [Fact]
    public void Check_Fapi1AdvancedClientWithAnHttpJwksUri_Refuses()
    {
        static ClientInfo Client(string jwksUri) => new(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            TlsClientCertificateBoundAccessTokens = true,
            IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.PS256,
            AuthorizationSignedResponseAlgorithm = SigningAlgorithms.PS256,
            JwksUri = new Uri(jwksUri),
        };

        Assert.NotEmpty(Check(Tenant(ClientSecurityProfile.Fapi1Advanced, Client("http://client.example.com/jwks"))));
        Assert.Empty(Check(Tenant(ClientSecurityProfile.Fapi1Advanced, Client("https://client.example.com/jwks"))));
    }

    [Fact]
    public void AJwksUriTheProfileRefuses_IsNamedOnOneLine()
    {
        var violation = Assert.Single(SecurityProfileConsistency.FindJwksUriViolations(
            new Uri("http://client.example.com/jwks?\r\nsecond line"),
            SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced)));

        Assert.Contains("second line", violation);
        Assert.DoesNotContain(violation, char.IsControl);
    }

    [Fact]
    public void RelativeUris_AreNamedAsNotHttps()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi1Advanced);
        var relative = new Uri("callback", UriKind.Relative);

        Assert.Single(SecurityProfileConsistency.FindJwksUriViolations(relative, requirements));
        Assert.Single(SecurityProfileConsistency.FindRedirectUriViolations([relative], requirements));
    }

    [Fact]
    public void For_TenantAndClient_IsTheFloorTightenedByTheClient()
    {
        var tenant = Tenant(ClientSecurityProfile.Fapi2);
        var client = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = ClientSecurityProfile.Fapi1Advanced };

        Assert.Same(SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2), SecurityProfileRequirements.For(tenant, null));
        Assert.Equal(
            SecurityProfileRequirements.For(client, ClientSecurityProfile.Fapi2),
            SecurityProfileRequirements.For(tenant, client));
    }
}
