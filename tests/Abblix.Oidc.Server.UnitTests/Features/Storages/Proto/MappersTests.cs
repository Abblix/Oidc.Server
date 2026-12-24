// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.Storages.Proto.Mappers;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Xunit;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using BackChannelAuthenticationStatus = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationStatus;
using StoredDeviceRequest = Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationRequest;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages.Proto;

public class MappersTests
{
    [Theory]
    [InlineData(JsonWebTokenStatus.Unknown)]
    [InlineData(JsonWebTokenStatus.Used)]
    [InlineData(JsonWebTokenStatus.Revoked)]
    public void JsonWebTokenStatusMapper_ToProto_CorrectMapping(JsonWebTokenStatus status)
    {
        var proto = status.ToProto();

        Assert.NotNull(proto);
        var result = proto.FromProto();
        Assert.Equal(status, result);
    }

    [Fact]
    public void TokenInfoMapper_ToProto_PreservesAllFields()
    {
        var tokenInfo = new TokenInfo("jwt-abc123", DateTimeOffset.Parse("2025-12-31T23:59:59.123Z", CultureInfo.InvariantCulture));

        var proto = tokenInfo.ToProto();

        Assert.Equal(tokenInfo.JwtId, proto.JwtId);
        Assert.NotNull(proto.ExpiresAt);

        var result = proto.FromProto();
        Assert.Equal(tokenInfo.JwtId, result.JwtId);
        Assert.Equal(tokenInfo.ExpiresAt.ToUnixTimeMilliseconds(), result.ExpiresAt.ToUnixTimeMilliseconds());
    }

    [Fact]
    public void RequestedClaimsMapper_ToProto_HandlesComplexClaims()
    {
        var claims = new RequestedClaims
        {
            UserInfo = new()
            {
                ["email"] = new RequestedClaimDetails
                {
                    Essential = true,
                    Value = "user@example.com",
                },
                ["name"] = new RequestedClaimDetails
                {
                    Values = ["John", "Jane"],
                },
            },
            IdToken = new()
            {
                ["sub"] = new RequestedClaimDetails { Essential = false },
            },
        };

        var proto = claims.ToProto();

        Assert.NotNull(proto);
        Assert.Equal(2, proto.UserInfo.Count);
        Assert.Single(proto.IdToken);

        var result = RequestedClaimsMapper.FromProto(proto);
        Assert.NotNull(result);
        Assert.NotNull(result.UserInfo);
        Assert.NotNull(result.IdToken);
        Assert.Equal(2, result.UserInfo.Count);
        Assert.True(result.UserInfo["email"].Essential);
        Assert.NotNull(result.UserInfo["name"].Values);
    }

    [Fact]
    public void RequestedClaimsMapper_ToProto_HandlesEmptyClaims()
    {
        var claims = new RequestedClaims
        {
            UserInfo = null,
            IdToken = null,
        };

        var proto = claims.ToProto();

        Assert.NotNull(proto);
        Assert.Empty(proto.UserInfo);
        Assert.Empty(proto.IdToken);
    }

    [Fact]
    public void RequestedClaimsMapper_ToProto_HandlesNullClaimDetail()
    {
        // OIDC Core 5.5: a claim requested with a null value is a voluntary claim with no constraints.
        var claims = new RequestedClaims
        {
            UserInfo = new() { ["email"] = null! },
        };

        var proto = claims.ToProto();

        Assert.Single(proto.UserInfo);
        var result = RequestedClaimsMapper.FromProto(proto);
        Assert.NotNull(result);
        Assert.NotNull(result.UserInfo);
        Assert.True(result.UserInfo.ContainsKey("email"));
    }

    [Fact]
    public void AuthSessionMapper_ToProto_PreservesAllOptionalFields()
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), "google")
        {
            AuthContextClassRef = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
            AuthenticationMethodReferences = ["pwd", "mfa", "face"],
            Email = "user@example.com",
            EmailVerified = true,
            SignedInAt = new DateTimeOffset(2026, 10, 6, 12, 0, 0, TimeSpan.Zero),
            AdditionalClaims = new JsonObject
            {
                ["tenant"] = "tenant-123",
                ["roles"] = new JsonArray("admin", "user"),
                ["count"] = 42,
            },
        };

        var proto = session.ToProto();

        Assert.Equal(session.Subject, proto.Subject);
        Assert.Equal(session.SessionId, proto.SessionId);
        Assert.Equal(session.IdentityProvider, proto.IdentityProvider);
        Assert.Equal(session.AuthContextClassRef, proto.AuthContextClassRef);
        Assert.Equal(3, proto.AuthenticationMethodReferences.Count);
        Assert.Equal(session.Email, proto.Email);
        Assert.True(proto.EmailVerified);
        Assert.NotNull(proto.AdditionalClaims);

        var result = proto.FromProto();
        Assert.Equal(session.Subject, result.Subject);
        Assert.Equal(session.Email, result.Email);
        Assert.Equal(session.EmailVerified, result.EmailVerified);
        Assert.Equal(session.SignedInAt, result.SignedInAt);
        Assert.NotNull(result.AdditionalClaims);
        Assert.Equal(42, result.AdditionalClaims["count"]!.GetValue<int>());
    }

    [Fact]
    public void AuthSessionMapper_ToProto_HandlesMinimalFields()
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), null!);

        var proto = session.ToProto();

        Assert.Equal(session.Subject, proto.Subject);
        Assert.Equal(string.Empty, proto.IdentityProvider);

        var result = proto.FromProto();
        Assert.Equal(session.Subject, result.Subject);
        Assert.Null(result.AuthContextClassRef);
        Assert.Null(result.AuthenticationMethodReferences);
    }

    [Fact]
    public void AuthorizationContextMapper_ToProto_HandlesUriConversion()
    {
        var context = new AuthorizationContext(
            "client-123",
            [TestConstants.DefaultScope, Scopes.Profile],
            null)
        {
            RedirectUri = new Uri("https://example.com/callback?state=xyz"),
            Resources =
            [
                new Uri("https://api.example.com/v1"),
                new Uri("https://api2.example.com/v2")
            ],
        };

        var proto = context.ToProto();

        Assert.Equal("https://example.com/callback?state=xyz", proto.RedirectUri);
        Assert.Equal(2, proto.Resources.Count);

        var result = AuthorizationContextMapper.FromProto(proto);
        Assert.Equal(context.RedirectUri, result.RedirectUri);
        Assert.NotNull(result.Resources);
        Assert.Equal(2, result.Resources.Length);
        Assert.Equal(context.Resources[0], result.Resources[0]);
    }

    [Fact]
    public void DeviceAuthorizationRequestMapper_RoundTrips_AResourceAsWritten()
    {
        const string resource = "https://orders.example.com";
        var request = new StoredDeviceRequest("client", [TestConstants.DefaultScope], [new Uri(resource)], "USERCODE");

        var result = request.ToProto().FromProto();

        Assert.Equal(resource, Assert.Single(result.Resources!).OriginalString);
    }

    [Fact]
    public void AuthorizationContextMapper_RoundTrips_AuthorizationDetails_ByteExact()
    {
        // The wire shape to preserve: member order, extension payload and mixed values, byte for byte.
        const string wireJson =
            """[{"type":"payment_initiation","actions":["initiate","status"],"locations":["https://api.bank.example/payments"],"instructedAmount":{"currency":"EUR","amount":"500.00"},"creditorAccount":{"iban":"DE02100100109307118603"}},{"type":"account_information","identifier":"acct-001"}]""";

        var rawArray = (System.Text.Json.Nodes.JsonArray)System.Text.Json.Nodes.JsonNode.Parse(wireJson)!;
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null)
        {
            AuthorizationDetails = rawArray,
        };

        var proto = context.ToProto();
        var result = AuthorizationContextMapper.FromProto(proto);

        Assert.NotNull(result.AuthorizationDetails);
        Assert.Equal(wireJson, result.AuthorizationDetails.ToJsonString());
        Assert.Equal(wireJson, proto.AuthorizationDetailsJson);
    }

    [Fact]
    public void AuthorizationRequestMapper_RoundTrips_AuthorizationDetails_ByteExact()
    {
        // PAR persists the request until /authorize redeems request_uri, so it must stay byte-exact.
        const string wireJson =
            """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";
        var rawArray = (System.Text.Json.Nodes.JsonArray)System.Text.Json.Nodes.JsonNode.Parse(wireJson)!;
        var request = new Abblix.Oidc.Server.Model.AuthorizationRequest
        {
            ClientId = "client-123",
            AuthorizationDetails = rawArray,
        };

        var proto = request.ToProto();
        var result = proto.FromProto();

        Assert.Equal(wireJson, proto.AuthorizationDetailsJson);
        Assert.NotNull(result.AuthorizationDetails);
        Assert.Equal(wireJson, result.AuthorizationDetails.ToJsonString());
    }

    [Fact]
    public void AuthorizationRequestMapper_RoundTrips_NullAuthorizationDetails()
    {
        var request = new Abblix.Oidc.Server.Model.AuthorizationRequest { ClientId = "client-123" };

        var proto = request.ToProto();
        var result = proto.FromProto();

        Assert.False(proto.HasAuthorizationDetailsJson);
        Assert.Null(result.AuthorizationDetails);
    }

    [Fact]
    public void AuthorizationContextMapper_RoundTrips_NullAuthorizationDetails()
    {
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);

        var proto = context.ToProto();
        var result = AuthorizationContextMapper.FromProto(proto);

        Assert.False(proto.HasAuthorizationDetailsJson);
        Assert.Null(result.AuthorizationDetails);
    }

    [Fact]
    public void AuthorizationContextMapper_RoundTrips_EmptyAuthorizationDetails_OmittedFromProto()
    {
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null)
        {
            AuthorizationDetails = new System.Text.Json.Nodes.JsonArray(),
        };

        var proto = context.ToProto();

        // Empty array is treated identically to null in protobuf storage - no point
        // persisting an empty marker that yields the same observable behavior.
        Assert.False(proto.HasAuthorizationDetailsJson);
    }

    [Fact]
    public void AuthorizationContextMapper_RoundTrips_Actor_ByteExact()
    {
        // RFC 8693 section 4.1 act claim.
        const string actorJson = """{"sub":"svc-worker-7","client_id":"svc-fleet"}""";
        var actor = (JsonObject)System.Text.Json.Nodes.JsonNode.Parse(actorJson)!;

        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null)
        {
            Actor = actor,
        };

        var proto = context.ToProto();
        var result = AuthorizationContextMapper.FromProto(proto);

        Assert.Equal(actorJson, proto.ActorJson);
        Assert.NotNull(result.Actor);
        Assert.Equal(actorJson, result.Actor.ToJsonString());
    }

    [Fact]
    public void AuthorizationContextMapper_RoundTrips_ChainedActor_PreservesNestedAct()
    {
        const string chainedActorJson =
            """{"sub":"svc-frontline","act":{"sub":"svc-backend"}}""";
        var actor = (JsonObject)System.Text.Json.Nodes.JsonNode.Parse(chainedActorJson)!;

        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null)
        {
            Actor = actor,
        };

        var proto = context.ToProto();
        var result = AuthorizationContextMapper.FromProto(proto);

        Assert.NotNull(result.Actor);
        Assert.Equal(chainedActorJson, result.Actor.ToJsonString());
        Assert.IsType<JsonObject>(result.Actor["act"]);
    }

    [Fact]
    public void AuthorizationContextMapper_RoundTrips_NullActor()
    {
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);

        var proto = context.ToProto();
        var result = AuthorizationContextMapper.FromProto(proto);

        Assert.False(proto.HasActorJson);
        Assert.Null(result.Actor);
    }

    [Fact]
    public void AuthorizationContextMapper_PreUpgradeWireBytes_DeserializeWithNullNewFields()
    {
        // Stored records may carry no tags 11 (authorization_details_json) or 12 (actor_json);
        // they must read back with nulls.
        var preUpgradeProto = new Abblix.Oidc.Server.Features.Storages.Proto.AuthorizationContext
        {
            ClientId = "client-123",
            CertificateSha256Thumbprint = "x5tValue",
            ProofKeyThumbprint = "jktValue",
            RedirectUri = "https://example.com/cb",
            Nonce = "n-0S6_WzA2Mj",
            CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            CodeChallengeMethod = CodeChallengeMethods.S256,
        };
        preUpgradeProto.Scope.Add(Scopes.OpenId);
        preUpgradeProto.Resources.Add("https://api.example.com");

        // Round-trip through actual wire bytes so we're testing the protobuf parser, not a
        // shortcut through in-memory object identity.
        var wireBytes = Google.Protobuf.MessageExtensions.ToByteArray(preUpgradeProto);
        var rehydratedProto = Abblix.Oidc.Server.Features.Storages.Proto.AuthorizationContext.Parser
            .ParseFrom(wireBytes);

        var result = AuthorizationContextMapper.FromProto(rehydratedProto);

        Assert.Equal("client-123", result.ClientId);
        Assert.Equal("x5tValue", result.CertificateSha256Thumbprint);
        Assert.Equal("jktValue", result.ProofKeyThumbprint);
        Assert.Equal(new Uri("https://example.com/cb"), result.RedirectUri);
        Assert.Equal("n-0S6_WzA2Mj", result.Nonce);

        Assert.False(rehydratedProto.HasAuthorizationDetailsJson);
        Assert.False(rehydratedProto.HasActorJson);
        Assert.Null(result.AuthorizationDetails);
        Assert.Null(result.Actor);
    }

    [Fact]
    public void AuthorizationContextMapper_NewWireBytes_PreserveBothAuthorizationDetailsAndActor()
    {
        const string adWire = """[{"type":"payment_initiation","actions":["initiate"]}]""";
        const string actorWire = """{"sub":"svc-actor"}""";

        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null)
        {
            AuthorizationDetails = (System.Text.Json.Nodes.JsonArray)System.Text.Json.Nodes.JsonNode.Parse(adWire)!,
            Actor = (JsonObject)System.Text.Json.Nodes.JsonNode.Parse(actorWire)!,
        };

        var wireBytes = Google.Protobuf.MessageExtensions.ToByteArray(context.ToProto());
        var rehydratedProto = Abblix.Oidc.Server.Features.Storages.Proto.AuthorizationContext.Parser
            .ParseFrom(wireBytes);
        var result = AuthorizationContextMapper.FromProto(rehydratedProto);

        Assert.True(rehydratedProto.HasAuthorizationDetailsJson);
        Assert.True(rehydratedProto.HasActorJson);
        Assert.Equal(adWire, result.AuthorizationDetails!.ToJsonString());
        Assert.Equal(actorWire, result.Actor!.ToJsonString());
    }

    [Fact]
    public void AuthorizationContextMapper_ToProto_HandlesPkce()
    {
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null)
        {
            CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            CodeChallengeMethod = CodeChallengeMethods.S256,
            Nonce = "n-0S6_WzA2Mj",
        };

        var proto = context.ToProto();

        Assert.Equal(context.CodeChallenge, proto.CodeChallenge);
        Assert.Equal(context.CodeChallengeMethod, proto.CodeChallengeMethod);
        Assert.Equal(context.Nonce, proto.Nonce);

        var result = AuthorizationContextMapper.FromProto(proto);
        Assert.Equal(context.CodeChallenge, result.CodeChallenge);
        Assert.Equal(context.CodeChallengeMethod, result.CodeChallengeMethod);
        Assert.Equal(context.Nonce, result.Nonce);
    }

    [Fact]
    public void AuthorizedGrantMapper_ToProto_HandlesIssuedTokens()
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var grant = new AuthorizedGrant(session, context)
        {
            IssuedTokens =
            [
                new TokenInfo("access-123", TimeProvider.System.GetUtcNow().AddHours(1)),
                new TokenInfo("refresh-456", TimeProvider.System.GetUtcNow().AddDays(30)),
                new TokenInfo("id-789", TimeProvider.System.GetUtcNow().AddHours(1))
            ],
        };

        var proto = grant.ToProto();

        Assert.Equal(3, proto.IssuedTokens.Count);
        Assert.Equal("access-123", proto.IssuedTokens[0].JwtId);

        var result = proto.FromProto();
        Assert.NotNull(result.IssuedTokens);
        Assert.Equal(3, result.IssuedTokens.Length);
        Assert.Equal(grant.IssuedTokens[0].JwtId, result.IssuedTokens[0].JwtId);
    }

    [Fact]
    public void AuthorizedGrantMapper_ToProto_HandlesNullTokens()
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var grant = new AuthorizedGrant(session, context);

        var proto = grant.ToProto();

        Assert.Empty(proto.IssuedTokens);

        var result = proto.FromProto();
        Assert.Null(result.IssuedTokens);
    }

    [Theory]
    [InlineData("grant_of_this_lineage")]
    [InlineData(null)]
    public void AuthorizedGrantMapper_RoundTrips_TheFamily(string? grantId)
    {
        var grant = new AuthorizedGrant(
            new AuthSession("user-123", "session-456", DateTimeOffset.UnixEpoch, "local"),
            new AuthorizationContext("client-123", [TestConstants.DefaultScope], null))
        {
            GrantId = grantId,
        };

        var result = grant.ToProto().FromProto();

        Assert.Equal(grantId, result.GrantId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AuthorizedGrantMapper_RoundTrips_WhenItWasAuthorized(bool authorized)
    {
        DateTimeOffset? authorizedAt = authorized ? new DateTimeOffset(2024, 1, 15, 11, 0, 0, 125, TimeSpan.Zero) : null;
        var grant = new AuthorizedGrant(
            new AuthSession("user-123", "session-456", DateTimeOffset.UnixEpoch, "local"),
            new AuthorizationContext("client-123", [TestConstants.DefaultScope], null))
        {
            AuthorizedAt = authorizedAt,
        };

        var result = grant.ToProto().FromProto();

        Assert.Equal(authorizedAt, result.AuthorizedAt);
    }

    [Fact]
    public void AuthorizationRequestMapper_ToProto_HandlesCultureInfo()
    {
        var request = new AuthorizationRequest
        {
            Scope = [TestConstants.DefaultScope],
            UiLocales =
            [
                new CultureInfo("en-US"),
                new CultureInfo("fr-FR"),
                new CultureInfo("de-DE")
            ],
            ClaimsLocales = [new CultureInfo("en-GB")],
        };

        var proto = request.ToProto();

        Assert.Equal(3, proto.UiLocales.Count);
        Assert.Equal("en-US", proto.UiLocales[0]);
        Assert.Equal("fr-FR", proto.UiLocales[1]);
        Assert.Single(proto.ClaimsLocales);

        var result = proto.FromProto();
        Assert.NotNull(result.UiLocales);
        Assert.Equal(3, result.UiLocales.Length);
        Assert.Equal("en-US", result.UiLocales[0].Name);
        Assert.Equal("fr-FR", result.UiLocales[1].Name);
        Assert.NotNull(result.ClaimsLocales);
        Assert.Equal("en-GB", result.ClaimsLocales[0].Name);
    }

    [Fact]
    public void AuthorizationRequestMapper_RoundTrips_Prompted()
    {
        var shownAt = new DateTimeOffset(2026, 10, 1, 12, 30, 45, 500, TimeSpan.Zero);
        var prompted = new Dictionary<string, DateTimeOffset>
        {
            [Prompts.SelectAccount] = shownAt,
            [Prompts.Login] = shownAt.AddMinutes(1),
        };
        var request = new AuthorizationRequest { Scope = [TestConstants.DefaultScope], Prompted = prompted };

        Assert.Equal(prompted, request.ToProto().FromProto().Prompted);
    }

    [Fact]
    public void AuthorizationRequestMapper_RoundTrips_OriginRequestUri()
    {
        var pushed = new Uri("urn:ietf:params:oauth:request_uri:pushed");
        var request = new AuthorizationRequest { Scope = [TestConstants.DefaultScope], OriginRequestUri = pushed };

        Assert.Equal(pushed, request.ToProto().FromProto().OriginRequestUri);
    }

    [Fact]
    public void AuthorizationRequestMapper_ToProto_HandlesMaxAge()
    {
        var request = new AuthorizationRequest
        {
            Scope = [TestConstants.DefaultScope],
            MaxAge = TimeSpan.FromMinutes(30),
        };

        var proto = request.ToProto();

        Assert.NotNull(proto.MaxAge);

        var result = proto.FromProto();
        Assert.NotNull(result.MaxAge);
        Assert.Equal(TimeSpan.FromMinutes(30), result.MaxAge);
    }

    // A protobuf duration ends at about 10,000 years, and a max_age kept at that end limits nothing either
    [Fact]
    public void AuthorizationRequestMapper_AMaxAgeBeyondTheStoredRange_IsKeptAtItsEnd()
    {
        var request = new AuthorizationRequest { MaxAge = TimeSpan.MaxValue };

        var result = request.ToProto().FromProto();

        Assert.Equal(TimeSpan.FromSeconds(Google.Protobuf.WellKnownTypes.Duration.MaxSeconds), result.MaxAge);
    }

    [Fact]
    public void AuthorizationRequestMapper_ToProto_HandlesAllOptionalFields()
    {
        var request = new AuthorizationRequest
        {
            Scope = [TestConstants.DefaultScope, Scopes.Profile, Scopes.Email],
            Claims = new RequestedClaims
            {
                IdToken = new() { ["email"] = new RequestedClaimDetails { Essential = true } },
            },
            ResponseType = [ResponseTypes.Code, ResponseTypes.IdToken],
            ClientId = "client-123",
            RedirectUri = TestConstants.DefaultRedirectUri,
            State = "state-xyz",
            ResponseMode = ResponseModes.FormPost,
            Nonce = "nonce-abc",
            Display = DisplayModes.Popup,
            Prompt = [Prompts.Login, Prompts.Consent],
            MaxAge = TimeSpan.FromMinutes(15),
            IdTokenHint = "eyJhbGc...",
            LoginHint = "user@example.com",
            AcrValues = ["urn:mace:incommon:iap:silver"],
            CodeChallenge = "challenge",
            CodeChallengeMethod = CodeChallengeMethods.S256,
            Request = "eyJhbGc...",
            RequestUri = new Uri("https://example.com/request.jwt"),
            Resources = [new Uri("https://api.example.com")],
        };

        var proto = request.ToProto();

        Assert.Equal(3, proto.Scope.Count);
        Assert.NotNull(proto.Claims);
        Assert.Equal(2, proto.ResponseType.Count);
        Assert.Equal("client-123", proto.ClientId);
        Assert.Equal(TestConstants.DefaultRedirectUri.OriginalString, proto.RedirectUri);
        Assert.Equal("state-xyz", proto.State);
        Assert.Equal(ResponseModes.FormPost, proto.ResponseMode);
        Assert.Equal("nonce-abc", proto.Nonce);
        Assert.Equal(DisplayModes.Popup, proto.Display);
        Assert.Equal("login consent", proto.Prompt);
        Assert.NotNull(proto.MaxAge);
        Assert.Equal("eyJhbGc...", proto.IdTokenHint);
        Assert.Equal("user@example.com", proto.LoginHint);
        Assert.Single(proto.AcrValues);
        Assert.Equal("challenge", proto.CodeChallenge);
        Assert.Equal(CodeChallengeMethods.S256, proto.CodeChallengeMethod);
        Assert.Equal("eyJhbGc...", proto.Request);
        Assert.Equal("https://example.com/request.jwt", proto.RequestUri);
        Assert.Single(proto.Resources);

        var result = proto.FromProto();
        Assert.Equal(request.ClientId, result.ClientId);
        Assert.Equal(request.State, result.State);
        Assert.Equal(request.Nonce, result.Nonce);
        Assert.Equal(request.Prompt, result.Prompt);
    }

    [Fact]
    public void AuthorizationRequestMapper_KeepsAnEmptyPromptApartFromAnAbsentOne()
    {
        var empty = new AuthorizationRequest { Prompt = [] }.ToProto().FromProto();
        var absent = new AuthorizationRequest { Prompt = null }.ToProto().FromProto();

        Assert.Equal(Array.Empty<string>(), empty.Prompt);
        Assert.Null(absent.Prompt);
    }

    [Theory]
    [InlineData(BackChannelAuthenticationStatus.Pending)]
    [InlineData(BackChannelAuthenticationStatus.Denied)]
    [InlineData(BackChannelAuthenticationStatus.Authenticated)]
    public void BackChannelAuthenticationRequestMapper_ToProto_HandlesStatus(
        BackChannelAuthenticationStatus status)
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var grant = new AuthorizedGrant(session, context);
        var request = new BackChannelAuthenticationRequest(grant, TimeProvider.System.GetUtcNow().AddMinutes(5)) { Status = status };

        var proto = request.ToProto();

        var result = proto.FromProto();
        Assert.Equal(status, result.Status);
    }

    // Null means no constraint, empty accepts nobody; a bare repeated
    // protobuf field cannot tell them apart.
    public static TheoryData<string[]?> RequestedSubjectShapes => new()
    {
        (string[]?)null,
        new string[0],
        new[] { "alice", "bob" },
    };

    [Theory]
    [MemberData(nameof(RequestedSubjectShapes))]
    public void BackChannelAuthenticationRequestMapper_RoundTrip_KeepsRequestedSubjects(string[]? subjects)
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(session, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            RequestedSubjects = subjects,
        };

        var result = request.ToProto().FromProto();

        Assert.Equal(subjects, result.RequestedSubjects);
    }

    // At completion an absent list reads the requirement from the grant; an empty one requires nothing.
    [Theory]
    [MemberData(nameof(RequestedSubjectShapes))]
    public void BackChannelAuthenticationRequestMapper_RoundTrip_KeepsRequiredAuthenticationLevels(string[]? levels)
    {
        var session = new AuthSession("user-123", "session-456", TimeProvider.System.GetUtcNow(), "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(session, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            RequiredAuthContextClassRefs = levels,
        };

        var result = request.ToProto().FromProto();

        Assert.Equal(levels, result.RequiredAuthContextClassRefs);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("""[]""")]
    [InlineData("""[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"123.50"}}]""")]
    public void BackChannelAuthenticationRequestMapper_RoundTrip_KeepsRequestedAuthorizationDetails(string? wire)
    {
        var moment = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var session = new AuthSession("user-123", "session-456", moment, "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var requested = wire is null ? null : (JsonArray)JsonNode.Parse(wire)!;
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(session, context), moment.AddMinutes(5))
        {
            RequestedAuthorizationDetails = requested,
        };

        var result = request.ToProto().FromProto();

        Assert.Equal(wire, result.RequestedAuthorizationDetails?.ToJsonString());
    }

    [Fact]
    public void BackChannelAuthenticationRequestMapper_RoundTrips_ClientNotificationFields()
    {
        // Ping and push delivery depend on the notification endpoint and its bearer token surviving storage.
        var fixedTime = DateTimeOffset.Parse("2026-01-01T00:00:00Z", CultureInfo.InvariantCulture);
        var session = new AuthSession("user-123", "session-456", fixedTime, "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var grant = new AuthorizedGrant(session, context);
        var request = new BackChannelAuthenticationRequest(grant, fixedTime.AddMinutes(5))
        {
            ClientNotificationEndpoint = new Uri("https://client.example/ciba-callback"),
            ClientNotificationToken = "notif-token-abc123",
        };

        var proto = request.ToProto();
        var result = proto.FromProto();

        Assert.Equal(request.ClientNotificationEndpoint, result.ClientNotificationEndpoint);
        Assert.Equal(request.ClientNotificationToken, result.ClientNotificationToken);
    }

    [Fact]
    public void BackChannelAuthenticationRequestMapper_RoundTrips_NullClientNotificationFields()
    {
        // Poll-mode requests carry no notification endpoint/token; the absence must survive
        // the round-trip as null rather than being coerced into an empty string.
        var fixedTime = DateTimeOffset.Parse("2026-01-01T00:00:00Z", CultureInfo.InvariantCulture);
        var session = new AuthSession("user-123", "session-456", fixedTime, "local");
        var context = new AuthorizationContext("client-123", [TestConstants.DefaultScope], null);
        var grant = new AuthorizedGrant(session, context);
        var request = new BackChannelAuthenticationRequest(grant, fixedTime.AddMinutes(5));

        var proto = request.ToProto();
        var result = proto.FromProto();

        Assert.Null(result.ClientNotificationEndpoint);
        Assert.Null(result.ClientNotificationToken);
    }
}
