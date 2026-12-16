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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Introspection;

// RFC 8693 section 4.1 gives "act" in an introspection response the same semantics as the claim, so the actors
// reach a caller as the subject does: under its own pseudonym, or not at all
public class IntrospectionActorTests
{
    private const string RealSubject = "real-user";
    private const string CurrentActor = "current-actor";
    private const string PriorActor = "prior-actor";
    private const string OwnerId = "owner";
    private const string CallerId = "caller";

    private readonly SubjectTypeConverter _converter =
        new(new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });

    // A pairwise client proves its sector by publishing its keys within it, which is what lets it be told the identifier
    // of an end user who authorized another client
    private static ClientInfo Client(string clientId, bool pairwise, bool provenSector = true) => new(clientId)
    {
        SubjectType = pairwise ? SubjectTypes.Pairwise : SubjectTypes.Public,
        SectorIdentifier = $"{clientId}.example.com",
        TokenEndpointAuthMethod = provenSector
            ? ClientAuthenticationMethods.PrivateKeyJwt
            : ClientAuthenticationMethods.ClientSecretBasic,
        JwksUri = provenSector ? new Uri($"https://{clientId}.example.com/keys") : null,
    };

    // The sector of a client that proves none is only a name it chose, which no end user's identifier is given for
    [Fact]
    public async Task APairwiseCallerWithNoProofOfItsSector_LearnsOfTheDelegation_WithoutAnyIdentifier()
    {
        var owner = Client(OwnerId, pairwise: true);
        var caller = Client(CallerId, pairwise: true, provenSector: false);

        var response = await IntrospectAsync(owner, caller);

        var act = Assert.IsType<JsonObject>(response[IanaClaimTypes.Act]);
        Assert.Null(act[IanaClaimTypes.Sub]);
        Assert.Null(Assert.IsType<JsonObject>(act[IanaClaimTypes.Act])[IanaClaimTypes.Sub]);
        Assert.Null(response[IanaClaimTypes.Sub]);
        Assert.True(response.ContainsKey(IanaClaimTypes.ClientId));
    }

    // Each actor is opened against the owner first, then sealed for the caller's own sector
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APairwiseCaller_SeesEveryActorUnderItsOwnPseudonym(bool ownerPairwise)
    {
        var owner = Client(OwnerId, ownerPairwise);
        var caller = Client(CallerId, pairwise: true);

        var response = await IntrospectAsync(owner, caller);

        var act = Assert.IsType<JsonObject>(response[IanaClaimTypes.Act]);
        Assert.Equal(_converter.Convert(CurrentActor, caller), act[IanaClaimTypes.Sub]!.GetValue<string>());
        Assert.Equal(_converter.Convert(PriorActor, caller), act[IanaClaimTypes.Act]![IanaClaimTypes.Sub]!.GetValue<string>());
        Assert.Equal(_converter.Convert(RealSubject, caller), response[IanaClaimTypes.Sub]!.GetValue<string>());
    }

    // A public caller other than the token's client is told no subject, so no actor either, only the chain's depth
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APublicCaller_LearnsOfTheDelegation_WithoutAnyIdentifier(bool ownerPairwise)
    {
        var owner = Client(OwnerId, ownerPairwise);
        var caller = Client(CallerId, pairwise: false);

        var response = await IntrospectAsync(owner, caller);

        var act = Assert.IsType<JsonObject>(response[IanaClaimTypes.Act]);
        Assert.Null(act[IanaClaimTypes.Sub]);
        var prior = Assert.IsType<JsonObject>(act[IanaClaimTypes.Act]);
        Assert.Null(prior[IanaClaimTypes.Sub]);
        Assert.Null(response[IanaClaimTypes.Sub]);
    }

    [Fact]
    public async Task TheTokensOwnClient_SeesTheActorsAsItsTokenCarriesThem()
    {
        var owner = Client(OwnerId, pairwise: true);

        var response = await IntrospectAsync(owner, owner);

        var act = Assert.IsType<JsonObject>(response[IanaClaimTypes.Act]);
        Assert.Equal(_converter.Convert(CurrentActor, owner), act[IanaClaimTypes.Sub]!.GetValue<string>());
    }

    private async Task<JsonObject> IntrospectAsync(ClientInfo owner, ClientInfo caller)
    {
        var processor = new IntrospectionRequestProcessor(new FixedSubjectTypeConverter(_converter));

        var token = new JsonWebToken();
        token.Payload.Subject = _converter.Convert(RealSubject, owner);
        token.Payload.ClientId = OwnerId;
        token.Payload.Json[IanaClaimTypes.Act] = new JsonObject
        {
            [IanaClaimTypes.Sub] = _converter.Convert(CurrentActor, owner),
            [IanaClaimTypes.Act] = new JsonObject { [IanaClaimTypes.Sub] = _converter.Convert(PriorActor, owner) },
        };
        var request = new ValidIntrospectionRequest(
            new IntrospectionRequest { Token = "token", TokenTypeHint = TokenTypeHints.AccessToken },
            caller,
            token,
            caller.ClientId == OwnerId ? null : owner);

        var result = await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var success));
        return success.Claims.NotNull(nameof(success.Claims));
    }
}
