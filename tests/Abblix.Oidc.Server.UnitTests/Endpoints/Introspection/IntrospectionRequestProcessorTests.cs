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
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Introspection;

public class IntrospectionRequestProcessorTests
{
    private readonly Mock<ISubjectTypeConverter> _subjectTypeConverter;
    private readonly IntrospectionRequestProcessor _processor;

    public IntrospectionRequestProcessorTests()
    {
        // Not reached for a caller that is the token's own client, nor for one that is not pairwise,
        // which is every case in this class: none of them introduces a pairwise caller.
        _subjectTypeConverter = new Mock<ISubjectTypeConverter>();

        _processor = new IntrospectionRequestProcessor(_subjectTypeConverter.Object);
    }

    private static IntrospectionRequest CreateIntrospectionRequest() => new()
    {
        Token = "access_token_value",
        TokenTypeHint = TokenTypeHints.AccessToken,
    };

    private static JsonWebToken CreateValidToken()
    {
        var token = new JsonWebToken();
        token.Payload.Json["sub"] = "user_123";
        token.Payload.Json[IanaClaimTypes.ClientId] = "client_456";
        token.Payload.Json[IanaClaimTypes.Scope] = "openid profile";
        return token;
    }

    // The caller defaults to the token's own client: any other caller gets the narrowed response.
    private static ValidIntrospectionRequest CreateValidIntrospectionRequest(
        IntrospectionRequest request,
        JsonWebToken? token = null,
        string? callerClientId = null,
        Uri[]? callerResourceLocations = null)
    {
        var clientId = callerClientId ?? token?.Payload.ClientId ?? "test_client";
        var caller = new ClientInfo(clientId) { ResourceLocations = callerResourceLocations };
        return new ValidIntrospectionRequest(request, caller, token!, tokenClient: null);
    }

    // RFC 7662 section 2.2: an active token is answered with "active": true.
    [Fact]
    public async Task ProcessAsync_WithValidToken_ShouldReturnActiveTrue()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.True(success.Active);
    }

    [Fact]
    public async Task ProcessAsync_WithValidToken_ShouldReturnClaims()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.NotNull(success.Claims);
        Assert.Equal("user_123", success.Claims["sub"]?.GetValue<string>());
        Assert.Equal("client_456", success.Claims[IanaClaimTypes.ClientId]?.GetValue<string>());
    }

    // RFC 7662 section 2.2: an inactive token is answered with "active": false.
    [Fact]
    public async Task ProcessAsync_WithNullToken_ShouldReturnActiveFalse()
    {
        var request = CreateIntrospectionRequest();
        var validRequest = CreateValidIntrospectionRequest(request);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.False(success.Active);
    }

    // RFC 7662 section 2.2: an inactive token is answered with no additional information.
    [Fact]
    public async Task ProcessAsync_WithNullToken_ShouldReturnNullClaims()
    {
        var request = CreateIntrospectionRequest();
        var validRequest = CreateValidIntrospectionRequest(request);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.Null(success.Claims);
    }

    [Fact]
    public async Task ProcessAsync_ShouldAlwaysSucceed()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ProcessAsync_ShouldEchoPayloadClaims()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.Same(token.Payload.Json, success.Claims);
        Assert.Equal("user_123", success.Claims?["sub"]?.GetValue<string>());
    }

    // RFC 7662 section 5: "measures MUST be taken to prevent disclosure of this information to unintended parties"
    // RFC 7662 section 2.2 members are all such a caller gets.
    [Fact]
    public async Task ProcessAsync_ForAnotherClientsToken_ShouldWithholdTheSubjectAndUnlistedClaims()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json["department"] = "finance";
        var validRequest = CreateValidIntrospectionRequest(request, token, callerClientId: "resource_server");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.NotNull(success.Claims);
        Assert.False(success.Claims.ContainsKey(IanaClaimTypes.Sub));
        Assert.False(success.Claims.ContainsKey("department"));

        // The caller still gets what it came for: who the token is for and what it may do.
        Assert.Equal("client_456", success.Claims[IanaClaimTypes.ClientId]?.GetValue<string>());
        Assert.Equal("openid profile", success.Claims[IanaClaimTypes.Scope]?.GetValue<string>());
    }

    // RFC 9396 section 9: the granted authorization_details MUST reach the resource server, in the access
    // token or by introspection. Section 9.2 lets them be filtered to the locations the caller answers for.
    [Fact]
    public async Task ProcessAsync_ForAResourceServerNamedInLocations_ReturnsItsOwnEntries()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json[IanaClaimTypes.AuthorizationDetails] = new JsonArray(
            new JsonObject
            {
                ["type"] = "payment_initiation",
                ["locations"] = new JsonArray("https://payments.example.com"),
            },
            new JsonObject
            {
                ["type"] = "account_information",
                ["locations"] = new JsonArray("https://accounts.example.com"),
            },
            new JsonObject { ["type"] = "addressed_to_nobody" });

        var validRequest = CreateValidIntrospectionRequest(
            request,
            token,
            callerClientId: "payments_resource_server",
            callerResourceLocations: [new Uri("https://payments.example.com")]);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        var details = Assert.IsType<JsonArray>(success.Claims![IanaClaimTypes.AuthorizationDetails]);

        // Its own entry, and only that one: the other resource server's is not its business, and an
        // entry naming no location is addressed to nobody in particular.
        var entry = Assert.Single(details);
        Assert.Equal("payment_initiation", entry!["type"]!.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_ForACallerThatNamesNoLocations_WithholdsTheDetails()
    {
        // Disclosure is opt-in per client: a caller named in no location gets none of the details.
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json[IanaClaimTypes.AuthorizationDetails] = new JsonArray(
            new JsonObject
            {
                ["type"] = "payment_initiation",
                ["locations"] = new JsonArray("https://payments.example.com"),
            });

        var validRequest = CreateValidIntrospectionRequest(
            request, token, callerClientId: "payments_resource_server");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.False(success.Claims!.ContainsKey(IanaClaimTypes.AuthorizationDetails));
    }

    // RFC 9396 section 12: "No additional transformation or normalization is to be done in evaluating
    // equivalence of string values"
    [Theory]
    [InlineData("https://api.example.com/accounts/../payments")]
    [InlineData("https://api.example.com/pa%79ments")]
    [InlineData("HTTPS://API.EXAMPLE.COM/PAYMENTS")]
    [InlineData("https://api.example.com:443/payments")]
    [InlineData("https://api.example.com/payments/")]
    [InlineData("https://api.example.com/payments#fragment")]
    [InlineData("https://someone@api.example.com/payments")]
    [InlineData("  https://api.example.com/payments  ")]
    public async Task ProcessAsync_ForALocationThatOnlyMatchesAfterNormalisation_WithholdsTheDetails(
        string location)
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json[IanaClaimTypes.AuthorizationDetails] = new JsonArray(
            new JsonObject
            {
                ["type"] = "payment_initiation",
                ["locations"] = new JsonArray(location),
            });

        var validRequest = CreateValidIntrospectionRequest(
            request,
            token,
            callerClientId: "payments_resource_server",
            callerResourceLocations: [new Uri("https://api.example.com/payments")]);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.False(success.Claims!.ContainsKey(IanaClaimTypes.AuthorizationDetails));
    }

    [Fact]
    public async Task ProcessAsync_ForAnEntryNamingSeveralLocations_DisclosesOnlyTheCallersOwn()
    {
        // RFC 7662 section 2.2 and RFC 9396 section 9.2 let the response be filtered per caller: an entry naming
        // several addresses would otherwise hand each of them the others.
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json[IanaClaimTypes.AuthorizationDetails] = new JsonArray(
            new JsonObject
            {
                ["type"] = "payment_initiation",
                ["locations"] = new JsonArray(
                    "https://payments.example.com",
                    "https://internal-ledger.corp.example/private"),
            });

        var validRequest = CreateValidIntrospectionRequest(
            request,
            token,
            callerClientId: "payments_resource_server",
            callerResourceLocations: [new Uri("https://payments.example.com")]);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        var details = Assert.IsType<JsonArray>(success.Claims![IanaClaimTypes.AuthorizationDetails]);
        var locations = Assert.IsType<JsonArray>(Assert.Single(details)!["locations"]);

        Assert.Equal("https://payments.example.com", Assert.Single(locations)!.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_ForACallerOnTheSameHostButAnotherPath_WithholdsTheDetails()
    {
        // Two resource servers behind one host is the ordinary shape, and a comparison that stopped at
        // the host would hand each of them the other's entries.
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json[IanaClaimTypes.AuthorizationDetails] = new JsonArray(
            new JsonObject
            {
                ["type"] = "payment_initiation",
                ["locations"] = new JsonArray("https://api.example.com/payments"),
            });

        var validRequest = CreateValidIntrospectionRequest(
            request,
            token,
            callerClientId: "accounts_resource_server",
            callerResourceLocations: [new Uri("https://api.example.com/accounts")]);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.False(success.Claims!.ContainsKey(IanaClaimTypes.AuthorizationDetails));
    }

    [Fact]
    public async Task ProcessAsync_ForTheTokensOwnClient_ReturnsTheDetailsWithoutAnyFilter()
    {
        // The token's own client receives its payload as it stands, which is what it already holds.
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        token.Payload.Json[IanaClaimTypes.AuthorizationDetails] = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation" });

        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        var details = Assert.IsType<JsonArray>(success.Claims![IanaClaimTypes.AuthorizationDetails]);
        Assert.Single(details);
    }

    [Fact]
    public async Task ProcessAsync_ShouldPreserveAllClaims()
    {
        var request = CreateIntrospectionRequest();
        var token = new JsonWebToken();
        token.Payload.Json["sub"] = "user_123";
        token.Payload.Json[IanaClaimTypes.ClientId] = "client_456";
        token.Payload.Json[IanaClaimTypes.Scope] = "openid profile email";
        token.Payload.Json["custom_claim"] = "custom_value";
        token.Payload.Json["aud"] = new JsonArray { "audience1", "audience2" };
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.NotNull(success.Claims);
        Assert.Equal(5, success.Claims.Count);
        Assert.Equal("user_123", success.Claims["sub"]?.GetValue<string>());
        Assert.Equal("client_456", success.Claims[IanaClaimTypes.ClientId]?.GetValue<string>());
        Assert.Equal("openid profile email", success.Claims[IanaClaimTypes.Scope]?.GetValue<string>());
        Assert.Equal("custom_value", success.Claims["custom_claim"]?.GetValue<string>());
        Assert.Equal(2, success.Claims["aud"]?.AsArray().Count);
    }

    [Fact]
    public async Task ProcessAsync_WithDifferentTokens_ShouldReturnDifferentClaims()
    {
        // Both tokens carry client_id as every minted access token does, and each is introspected by its own
        // client, so the responses are the full ones.
        var request1 = CreateIntrospectionRequest();
        var token1 = new JsonWebToken();
        token1.Payload.Json["sub"] = "user_1";
        token1.Payload.Json[IanaClaimTypes.ClientId] = "client_456";
        var validRequest1 = CreateValidIntrospectionRequest(request1, token1);

        var request2 = CreateIntrospectionRequest();
        var token2 = new JsonWebToken();
        token2.Payload.Json["sub"] = "user_2";
        token2.Payload.Json[IanaClaimTypes.ClientId] = "client_456";
        var validRequest2 = CreateValidIntrospectionRequest(request2, token2);

        var result1 = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest1);
        var result2 = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest2);

        Assert.True(result1.TryGetSuccess(out var success1));
        Assert.True(result2.TryGetSuccess(out var success2));
        Assert.Equal("user_1", success1.Claims?["sub"]?.GetValue<string>());
        Assert.Equal("user_2", success2.Claims?["sub"]?.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_WithEmptyTokenPayload_ShouldReturnActiveTrueWithEmptyClaims()
    {
        var request = CreateIntrospectionRequest();
        var token = new JsonWebToken();
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.True(success.Active);
        Assert.NotNull(success.Claims);
        Assert.Empty(success.Claims);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnIntrospectionSuccess()
    {
        var request = CreateIntrospectionRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.IsType<IntrospectionSuccess>(success);
    }

    [Fact]
    public async Task ProcessAsync_WithComplexClaims_ShouldPreserveStructure()
    {
        var request = CreateIntrospectionRequest();
        var token = new JsonWebToken();
        token.Payload.Json["sub"] = "user_123";
        // Every access token this server mints carries client_id, and the caller here is that same client -
        // this case is about the full response its own client receives.
        token.Payload.Json[IanaClaimTypes.ClientId] = "client_456";
        token.Payload.Json["address"] = new JsonObject
        {
            ["street"] = "123 Main St",
            ["city"] = "New York",
            ["country"] = "USA"
        };
        token.Payload.Json["roles"] = new JsonArray { "admin", "user", "viewer" };
        var validRequest = CreateValidIntrospectionRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.NotNull(success.Claims);
        var address = success.Claims["address"]?.AsObject();
        Assert.NotNull(address);
        Assert.Equal("123 Main St", address["street"]?.GetValue<string>());
        Assert.Equal("New York", address["city"]?.GetValue<string>());
        Assert.Equal("USA", address["country"]?.GetValue<string>());
        var roles = success.Claims["roles"]?.AsArray();
        Assert.NotNull(roles);
        Assert.Equal(3, roles.Count);
        Assert.Equal("admin", roles[0]?.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_ShouldNeverReturnError()
    {
        var request = CreateIntrospectionRequest();
        var validRequest = CreateValidIntrospectionRequest(request);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.False(result.TryGetFailure(out _));
    }
}
