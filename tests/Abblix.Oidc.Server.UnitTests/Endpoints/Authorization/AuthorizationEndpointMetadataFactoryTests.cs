// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public class AuthorizationEndpointMetadataFactoryTests
{
    private static IAuthorizationResponseBuilder Builder(string responseType)
        => Mock.Of<IAuthorizationResponseBuilder>(p => p.ResponseType == responseType);

    private static AuthorizationEndpointMetadata ImplicitFlowEnabled()
        => AuthorizationEndpointMetadataFactory.Create(
            [Builder(ResponseTypes.Code), Builder(ResponseTypes.Token), Builder(ResponseTypes.IdToken)]);

    private static AuthorizationEndpointMetadata ImplicitFlowDisabled()
        => AuthorizationEndpointMetadataFactory.Create([Builder(ResponseTypes.Code)]);

    [Fact]
    public void Create_ShouldIndicateRequestParameterSupported()
    {
        Assert.True(ImplicitFlowEnabled().RequestParameterSupported);
    }

    [Fact]
    public void Create_ShouldIndicateClaimsParameterSupported()
    {
        Assert.True(ImplicitFlowEnabled().ClaimsParameterSupported);
    }

    // OAuth 2.1 omits the implicit grant, so it stays off until EnableImplicitFlow() is called.
    [Fact]
    public void Create_ResponseTypesSupported_WhenImplicitFlowDisabled_ContainsOnlyCode()
    {
        Assert.Equal([ResponseTypes.Code], ImplicitFlowDisabled().ResponseTypesSupported);
    }

    [Fact]
    public void Create_ResponseTypesSupported_WhenImplicitFlowEnabled_ContainsAllSevenCombinations()
    {
        Assert.Equal(
            new[]
            {
                ResponseTypes.Code,
                ResponseTypes.Token,
                ResponseTypes.IdToken,
                $"{ResponseTypes.Code} {ResponseTypes.Token}",
                $"{ResponseTypes.Code} {ResponseTypes.IdToken}",
                $"{ResponseTypes.Token} {ResponseTypes.IdToken}",
                $"{ResponseTypes.Code} {ResponseTypes.Token} {ResponseTypes.IdToken}",
            },
            ImplicitFlowEnabled().ResponseTypesSupported);
    }

    [Fact]
    public void Create_ResponseTypesSupported_WhenNoneEnabled_ContainsNone()
    {
        var metadata = AuthorizationEndpointMetadataFactory.Create(
            [Builder(ResponseTypes.Code), Builder(ResponseTypes.None)]);

        Assert.Contains(ResponseTypes.None, metadata.ResponseTypesSupported);
    }

    [Fact]
    public void Create_ResponseTypesSupported_WhenNoneDisabled_OmitsNone()
    {
        Assert.DoesNotContain(ResponseTypes.None, ImplicitFlowDisabled().ResponseTypesSupported);
    }
}
