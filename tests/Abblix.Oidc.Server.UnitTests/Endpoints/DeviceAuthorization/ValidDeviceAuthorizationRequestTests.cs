// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Xunit;
using WireRequest = Abblix.Oidc.Server.Model.DeviceAuthorizationRequest;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DeviceAuthorization;

public class ValidDeviceAuthorizationRequestTests
{
    [Fact]
    public void AScopeOfARequestedResource_IsKeptWithTheScopes()
    {
        const string resourceScope = "orders.read";
        var context = new DeviceAuthorizationValidationContext(new WireRequest(), new ClientRequest())
        {
            ClientInfo = new ClientInfo("device_client"),
            Scope = [new ScopeDefinition(Scopes.OpenId)],
            Resources = [new ResourceDefinition(new Uri("https://orders.example.com"), new ScopeDefinition(resourceScope))],
        };

        var valid = new ValidDeviceAuthorizationRequest(context);

        Assert.Equal([Scopes.OpenId, resourceScope], valid.Scope);
    }

    // The scope is filled with the default either way, so the request records which it was. A request naming only
    // an offline_access the client may not receive names none.
    [Theory]
    [InlineData(null, false, true)]
    [InlineData(new string[0], false, true)]
    [InlineData(new[] { Scopes.OpenId }, false, false)]
    [InlineData(new[] { Scopes.OfflineAccess }, false, true)]
    [InlineData(new[] { Scopes.OfflineAccess }, true, false)]
    public void WhetherTheClientNamedAScope_IsReadFromTheRequestAsSent(
        string[]? named, bool mayReceiveRefreshToken, bool expected)
    {
        var context = new DeviceAuthorizationValidationContext(new WireRequest { Scope = named }, new ClientRequest())
        {
            ClientInfo = new ClientInfo("device_client")
            {
                AllowedGrantTypes = mayReceiveRefreshToken
                    ? [GrantTypes.DeviceAuthorization, GrantTypes.RefreshToken]
                    : [GrantTypes.DeviceAuthorization],
            },
            Scope = [new ScopeDefinition(Scopes.OpenId)],
        };

        var valid = new ValidDeviceAuthorizationRequest(context);

        Assert.Equal(expected, valid.ClientNamedNoScope);
    }
}
