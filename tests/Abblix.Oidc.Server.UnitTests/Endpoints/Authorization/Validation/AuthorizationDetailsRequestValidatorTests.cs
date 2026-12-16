// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Moq;
using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

// IAuthorizationDetailsPolicy is registered with TryAdd, so a host may replace or wrap it,
// and this adapter is where that answer meets the request context.
public class AuthorizationDetailsRequestValidatorTests
{
    private static readonly JsonArray Requested = new(new JsonObject { ["type"] = "payment_initiation" });

    private static AuthorizationValidationContext Context(JsonArray? authorizationDetails)
        => new(
            new AuthorizationRequest
            {
                ClientId = TestConstants.DefaultClientId,
                ResponseType = [ResponseTypes.Code],
                RedirectUri = TestConstants.DefaultRedirectUri,
                Scope = [Scopes.OpenId],
                AuthorizationDetails = authorizationDetails,
            })
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
            ResponseMode = ResponseModes.Query,
        };

    [Fact]
    public async Task WhatThePolicyAccepts_IsRecorded()
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var validator = new AuthorizationDetailsRequestValidator(StubAuthorizationDetailsPolicy.Accepting);

        Assert.Null(await validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.NotNull(context.AuthorizationDetails);
        Assert.Single(context.AuthorizationDetails);
    }

    [Fact]
    public async Task ARequestWithoutAuthorizationDetails_RecordsNothing()
    {
        var context = Context(null);
        var validator = new AuthorizationDetailsRequestValidator(StubAuthorizationDetailsPolicy.Accepting);

        Assert.Null(await validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.Null(context.AuthorizationDetails);
    }

    [Fact]
    public async Task WhatThePolicyRefuses_IsAnInvalidAuthorizationDetailsError()
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var validator = new AuthorizationDetailsRequestValidator(
            StubAuthorizationDetailsPolicy.Refusing("amount exceeds the client's cap"));

        var error = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
    }

    // Recording nothing would authorize the request with its authorization_details gone, unseen by client and
    // resource server, so dropping every entry is raised as a fault.
    [Fact]
    public async Task APolicyThatDropsEveryEntry_IsAFault()
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var validator = new AuthorizationDetailsRequestValidator(StubAuthorizationDetailsPolicy.Emptying);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(
            () => validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.Contains(nameof(IAuthorizationDetailsPolicy), thrown.Message, StringComparison.Ordinal);
        Assert.Null(context.AuthorizationDetails);
    }

    [Fact]
    public async Task APolicyThatEmptiesTheRequestAsItAnswers_IsAFault()
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var policy = StubAuthorizationDetailsPolicy.ClearingInPlace;
        var validator = new AuthorizationDetailsRequestValidator(policy);

        await Assert.ThrowsAsync<InvalidOperationException>(() => validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.Null(context.AuthorizationDetails);

        // The premise the guard rests on: the policy is handed the live array, and this shape empties
        // the very thing a guard reading the request afterwards would count.
        Assert.Same(context.Request.AuthorizationDetails, policy.LastSeen);
        Assert.Empty(context.Request.AuthorizationDetails!);
    }
}
