// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Mvc.Features.ConfigurableRoutes;
using Abblix.Oidc.Server.Mvc.Model;
using Microsoft.AspNetCore.Mvc.ApiExplorer;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using Core = Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Mvc.UnitTests.Model;

public class UserInfoRequestTests
{
    [Fact]
    public void AccessToken_is_the_token_of_the_form()
    {
#pragma warning disable CS0618
        var request = new UserInfoRequest { AccessToken = "token" };
        Core.UserInfoRequest core = request;

        Assert.Equal("token", request.AccessTokenInForm);
        Assert.Equal("token", request.AccessToken);
        Assert.Equal("token", core.AccessTokenInForm);
        Assert.Equal("token", core.AccessToken);
#pragma warning restore CS0618
    }

    [Fact]
    public void The_endpoint_describes_the_token_of_the_form_alone()
    {
        var services = new ServiceCollection().AddLogging();
        services.AddOidcControllers().ConfigureRoutes(new ConfigurationBuilder().Build().GetSection("Routes"));
        using var provider = services.BuildServiceProvider();

        var parameters = provider.GetRequiredService<IApiDescriptionGroupCollectionProvider>()
            .ApiDescriptionGroups.Items
            .SelectMany(group => group.Items)
            .Where(description => description.ActionDescriptor.Parameters
                .Any(parameter => parameter.ParameterType == typeof(UserInfoRequest)))
            .SelectMany(description => description.ParameterDescriptions)
            .Where(parameter => parameter.ModelMetadata.ContainerType == typeof(UserInfoRequest))
            .Select(parameter => parameter.Name)
            .Distinct();

        Assert.Equal([Core.UserInfoRequest.Parameters.AccessToken], parameters);
    }
}
