// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

public partial class AuthenticationCompletionHandlerTests
{
    // FAPI CIBA section 5.2.2 forbids push, and a push client never redeems where its profile is checked again.
    // Not access_denied: CIBA Core 1.0 section 12 keeps that for the end user's own denial.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, null)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null)]
    [InlineData(ClientSecurityProfile.None, ClientSecurityProfile.Fapi2)]
    public async Task CompleteAuthenticationAsync_PushMode_UnderAFapiProfile_SendsTransactionFailedAndNoTokens(
        ClientSecurityProfile tenantProfile, ClientSecurityProfile? clientProfile)
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);

        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var loggers = new RecordingLoggerFactory();
        var client = PushClient();
        client.SecurityProfile = clientProfile;

        await CreatePushModeHandler(logger: loggers.CreateLogger<PushModeCompletionHandler>())
            .CompleteAuthenticationAsync(
                new TestIssuer { DefaultSecurityProfile = tenantProfile }.ToTenant(),
                AuthReqId, request, client, _expiresIn);

        _tokenRequestProcessor.VerifyNoOtherCalls();
        _notificationService.Verify(
            n => n.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.Is<IBackChannelNotificationRequest>(payload =>
                    payload is BackChannelPushErrorNotificationRequest
                    && ((BackChannelPushErrorNotificationRequest)payload).Error == ErrorCodes.TransactionFailed),
                BackchannelTokenDeliveryModes.Push),
            Times.Once);
        _notificationService.VerifyNoOtherCalls();
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        var entry = Assert.Single(
            loggers.Entries,
            entry => entry.EventId.Id == LogEvents.Device.PushModeCompletionHandler.DeliveryRefusedByProfile);
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_UnderNoProfile_IssuesTheTokens()
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);

        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();
        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new OidcError(ErrorCodes.InvalidRequest, "not issued"));

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.None }.ToTenant(),
            AuthReqId, request, PushClient(), _expiresIn);

        _tokenRequestProcessor.Verify(
            p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()),
            Times.Once);
    }
}
