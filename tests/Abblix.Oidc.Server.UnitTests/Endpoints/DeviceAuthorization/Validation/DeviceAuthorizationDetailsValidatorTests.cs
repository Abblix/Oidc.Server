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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DeviceAuthorization.Validation;

public class DeviceAuthorizationDetailsValidatorTests
{
    private static readonly JsonArray Requested = new(new JsonObject { ["type"] = "payment_initiation" });

    private static DeviceAuthorizationValidationContext Context(JsonArray? authorizationDetails)
        => new(
            new DeviceAuthorizationRequest { AuthorizationDetails = authorizationDetails },
            new ClientRequest())
        {
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        };

    [Fact]
    public async Task WhatThePolicyAccepts_IsRecorded()
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var validator = new DeviceAuthorizationDetailsValidator(StubAuthorizationDetailsPolicy.Accepting);

        Assert.Null(await validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.NotNull(context.AuthorizationDetails);
        Assert.Single(context.AuthorizationDetails);
    }

    [Fact]
    public async Task WhatThePolicyRefuses_IsAnInvalidAuthorizationDetailsError()
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var validator = new DeviceAuthorizationDetailsValidator(
            StubAuthorizationDetailsPolicy.Refusing("amount exceeds the client's cap"));

        var error = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);
    }

    // Both shapes: a policy may answer a fresh empty array, or empty the array the adapter handed over.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task APolicyThatDropsEveryEntry_IsAFault(bool inPlace)
    {
        var context = Context((JsonArray)Requested.DeepClone());
        var policy = inPlace
            ? StubAuthorizationDetailsPolicy.ClearingInPlace
            : StubAuthorizationDetailsPolicy.Emptying;
        var validator = new DeviceAuthorizationDetailsValidator(policy);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(
            () => validator.ValidateAsync(SingleIssuer.Tenant, context));

        Assert.Contains(nameof(IAuthorizationDetailsPolicy), thrown.Message, StringComparison.Ordinal);
        Assert.Null(context.AuthorizationDetails);

        // The premise the guard rests on: the policy is handed the live array, so the in-place shape
        // empties the very thing a guard reading the request afterwards would count.
        Assert.Same(context.Request.AuthorizationDetails, policy.LastSeen);
        if (inPlace)
            Assert.Empty(context.Request.AuthorizationDetails!);
    }
}
