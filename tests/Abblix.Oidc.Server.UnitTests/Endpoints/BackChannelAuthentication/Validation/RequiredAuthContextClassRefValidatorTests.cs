// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class RequiredAuthContextClassRefValidatorTests
{
    private const string Level = "urn:example:acr:strong";

    // A non-string qualifier names a level nobody can hold, so it is refused before any end user is disturbed.
    [Fact]
    public async Task AMalformedEssentialAcr_IsRefusedAsAnInvalidRequest()
    {
        var context = ContextRequiring(new RequestedClaimDetails { Essential = true, Values = [42] });

        var error = await new RequiredAuthContextClassRefValidator().ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task AWellFormedEssentialAcr_ReachesTheHostAsTheRequiredLevels()
    {
        var context = ContextRequiring(new RequestedClaimDetails { Essential = true, Values = [Level] });

        var error = await new RequiredAuthContextClassRefValidator().ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Equal([Level], Assert.IsType<string[]>(new ValidBackChannelAuthenticationRequest(context).RequiredAuthContextClassRefs));
    }

    [Fact]
    public async Task AVoluntaryAcr_RequiresNoLevel()
    {
        var context = ContextRequiring(new RequestedClaimDetails { Values = [Level] });

        var error = await new RequiredAuthContextClassRefValidator().ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Null(new ValidBackChannelAuthenticationRequest(context).RequiredAuthContextClassRefs);
    }

    private static BackChannelAuthenticationValidationContext ContextRequiring(RequestedClaimDetails acr)
    {
        var request = new BackChannelAuthenticationRequest
        {
            Claims = new RequestedClaims { IdToken = new() { [IanaClaimTypes.Acr] = acr } },
        };

        return new BackChannelAuthenticationValidationContext(request, new ClientRequest())
        {
            ClientInfo = new ClientInfo("test-client"),
        };
    }
}
