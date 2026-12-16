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
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

public partial class AuthenticationCompletionHandlerTests
{
    // The identifier a push delivery carries is sealed for the client held at completion, so a request taken for one
    // notification endpoint is completed only for a client that still holds it
    [Theory]
    [InlineData("https://client.example.com/ciba/notify", true)]
    [InlineData("https://app.b.example/notify", false)]
    public async Task CompleteAuthenticationAsync_PushMode_ForAPairwiseClient_IssuesTokensOnlyWhileItHoldsTheEndpointTheRequestWasTakenFor(
        string clientEndpoint, bool issues)
    {
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
            BackChannelClientNotificationEndpoint = new Uri(clientEndpoint),
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = new Uri(clientEndpoint).Host,
        };
        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new OidcError(ErrorCodes.InvalidRequest, "stop here"));
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _tokenRequestProcessor.Verify(
            p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()),
            issues ? Times.Once() : Times.Never());
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
    }
}
