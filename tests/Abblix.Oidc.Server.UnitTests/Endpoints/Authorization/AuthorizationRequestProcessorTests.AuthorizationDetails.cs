// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    private sealed class GrantCapture
    {
        public AuthorizedGrant? Grant { get; set; }
    }

    private GrantCapture SetupSuccessfulAuthCodeFlow(
        ValidAuthorizationRequest request,
        AuthSession session,
        UserConsents consents)
    {
        var capture = new GrantCapture();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .Callback<TenantDefinition, AuthorizedGrant, TimeSpan>((_, grant, _) => capture.Grant = grant)
            .ReturnsAsync("code");

        return capture;
    }

    [Fact]
    public async Task ProcessAsync_AuthorizationDetailsPendingForConsent_ReturnsConsentRequired()
    {
        var pendingAd = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var request = CreateRequest(authorizationDetails: pendingAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(pendingAuthorizationDetails: pendingAd);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var consentRequired = Assert.IsType<ConsentRequired>(result);
        Assert.Same(pendingAd, consentRequired.RequiredUserConsents.AuthorizationDetails);
    }

    [Fact]
    public async Task ProcessAsync_AuthorizationDetailsAllDenied_ReturnsAccessDenied()
    {
        // Provider returned Granted.AuthorizationDetails = [] (empty, not null) while the
        // request carried AD entries -- the canonical "user denied every entry" signal.
        var requestedAd = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: new JsonArray());

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    // The provider gets the request's own array, so one narrowing it in place empties the set the
    // denial is measured against, and a token with no authorization_details would be issued.
    [Fact]
    public async Task ProcessAsync_AConsentProviderEmptyingTheRequestInPlace_StillReturnsAccessDenied()
    {
        var requestedAd = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: new JsonArray());

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .Callback(() => requestedAd.Clear())
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    [Fact]
    public async Task ProcessAsync_AuthorizationDetailsNarrowedByProvider_PropagatesNarrowToContext()
    {
        var requestedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "500.00" });
        var narrowedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "200.00" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: narrowedAd);

        var capture = SetupSuccessfulAuthCodeFlow(request, session, consents);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capture.Grant);
        // The context holds a clone of the array, so compare the JSON rather than the reference
        Assert.Equal(narrowedAd.ToJsonString(), capture.Grant.Context.AuthorizationDetails!.ToJsonString());
    }

    [Fact]
    public async Task ProcessAsync_PolicyNormalisesGrantedDetails_TokenReflectsTheNormalisedSet()
    {
        // A provider rebuilding from the client's request hands back the uncapped amount. The validator
        // returns a capped entry rather than failing, so only its returned value is approved.
        var requestedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "1000" });
        var grantedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "5000" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: grantedAd);

        _authorizationDetailsPolicy
            .Setup(p => p.ApplyGrantedAsync(
                TestTenant.Matched,
                It.IsAny<JsonArray?>(), It.IsAny<JsonArray?>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((TenantDefinition _, JsonArray? ad, JsonArray? _, ClientInfo _, CancellationToken _) =>
                CapAmount(ad, 800m) ?? new JsonArray());

        var capture = SetupSuccessfulAuthCodeFlow(request, session, consents);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capture.Grant);
        var emitted = capture.Grant.Context.AuthorizationDetails!;
        Assert.Equal("800", emitted[0]!["amount"]!.GetValue<string>());
    }

    // Returns a capped clone rather than editing the entry, so only the return value holds it.
    private static JsonArray? CapAmount(JsonArray? details, decimal cap)
    {
        if (details is null)
            return null;

        var capped = new JsonArray();
        foreach (var entry in details)
        {
            var clone = (JsonObject)entry!.DeepClone();
            var parsed = decimal.TryParse(
                clone["amount"]?.GetValue<string>(),
                NumberStyles.Number,
                CultureInfo.InvariantCulture,
                out var amount);

            if (parsed && amount > cap)
                clone["amount"] = cap.ToString(CultureInfo.InvariantCulture);

            capped.Add(clone);
        }

        return capped;
    }

    [Fact]
    public async Task ProcessAsync_ConsentDropsOneEntryFromMultiSet_TokenReflectsRemaining()
    {
        // RFC 9396 section 3 lets the user grant a subset of the details; a per-type validator sees one
        // entry, so a choice across entries belongs to the consent layer.
        var requestedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation" },
            new JsonObject { ["type"] = "account_information" });
        var partialAd = new JsonArray(
            new JsonObject { ["type"] = "account_information" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: partialAd);

        var capture = SetupSuccessfulAuthCodeFlow(request, session, consents);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capture.Grant);
        // The context holds a clone of the array, so compare the JSON rather than the reference
        Assert.Equal(partialAd.ToJsonString(), capture.Grant.Context.AuthorizationDetails!.ToJsonString());
        Assert.Single(capture.Grant.Context.AuthorizationDetails);
    }

    [Fact]
    public async Task ProcessAsync_ConsentAppliesCrossDetailCapAcrossEntries_TokenReflectsCappedSet()
    {
        // Per-type validators cannot tell that the third entry tips over a total cap; the consent provider
        // sees the whole list.
        var requestedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "500" },
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "500" },
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "500" });
        var cappedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "500" },
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "500" },
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "0" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: cappedAd);

        var capture = SetupSuccessfulAuthCodeFlow(request, session, consents);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capture.Grant);
        var emitted = capture.Grant.Context.AuthorizationDetails!;
        Assert.Equal(3, emitted.Count);
        Assert.Equal("0", emitted[2]!["amount"]!.GetValue<string>());
    }

    [Fact]
    public async Task ProcessAsync_LegacyProviderReturnsNullGrantedAd_FallsBackToRequestValue()
    {
        // A provider leaving Granted.AuthorizationDetails null gets the request's validated entries.
        var requestedAd = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents();

        var capture = SetupSuccessfulAuthCodeFlow(request, session, consents);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capture.Grant);
        // The context holds a clone of the array, so compare the JSON rather than the reference
        Assert.Equal(requestedAd.ToJsonString(), capture.Grant.Context.AuthorizationDetails!.ToJsonString());
    }

    // The requested entries pass through only when the consent provider gave no list, so an empty
    // answer from a replaced backstop cannot bring them back.
    [Fact]
    public async Task ProcessAsync_ReplacedBackstopAnsweringEmpty_DoesNotEmitTheRequest()
    {
        var requestedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "200" });
        var grantedAd = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation", ["amount"] = "100" });
        var request = CreateRequest(authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = CreateConsents(grantedAuthorizationDetails: grantedAd);

        var backstop = new Mock<IConsentConstraintEnforcer>(MockBehavior.Strict);
        backstop
            .Setup(b => b.EnforceAsync(
                TestTenant.Matched,
                It.IsAny<ValidAuthorizationRequest>(), It.IsAny<ConsentDefinition>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<JsonArray, OidcError>)new JsonArray());

        var capture = SetupSuccessfulAuthCodeFlow(request, session, consents);

        await ProcessorWith(backstop.Object).ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capture.Grant);
        Assert.Null(capture.Grant.Context.AuthorizationDetails);
    }
}
