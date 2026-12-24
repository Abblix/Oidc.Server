// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DeviceAuthorization.Validation;

public class ScopeValidatorTests
{
    private delegate bool TryGetCallback(string scope, out ScopeDefinition? definition);

    // offline_access is ignored for a client that may not receive the refresh token it asks for, by refresh or
    // token exchange grant, so the end user is not asked for it and the grant does not carry it.
    [Theory]
    [InlineData(new[] { GrantTypes.DeviceAuthorization }, true, null, false)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization }, false, null, false)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization, GrantTypes.RefreshToken }, true, null, true)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization, GrantTypes.TokenExchange }, true, null, true)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization, GrantTypes.RefreshToken }, false, ErrorCodes.InvalidScope, false)]
    public async Task OfflineAccess_IsReceivedOnlyByAClientThatMayReceiveARefreshToken(
        string[] allowedGrantTypes, bool offlineAccessAllowed, string? error, bool received)
    {
        var scopeManager = new Mock<IScopeManager>();
        scopeManager
            .Setup(m => m.TryGet(It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(scope);
                return true;
            }));
        var context = new DeviceAuthorizationValidationContext(
            new DeviceAuthorizationRequest { Scope = [Scopes.OpenId, Scopes.OfflineAccess] },
            new ClientRequest { ClientId = "device-client" })
        {
            ClientInfo = new ClientInfo("device-client")
            {
                OfflineAccessAllowed = offlineAccessAllowed,
                AllowedGrantTypes = allowedGrantTypes,
            },
        };

        var result = await new ScopeValidator(scopeManager.Object).ValidateAsync(context);

        Assert.Equal(error, result?.Error);
        Assert.Equal(error is null, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OpenId));
        Assert.Equal(received, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OfflineAccess));
    }
}
