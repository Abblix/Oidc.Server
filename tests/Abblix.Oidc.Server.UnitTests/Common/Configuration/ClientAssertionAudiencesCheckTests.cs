// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

/// <summary>
/// A client's assertion audiences, and those given to new clients, are bound as configuration writes a set of flags; a
/// set lacking the issuer identifier, or holding a bit the enumeration does not define, is refused at startup.
/// </summary>
public class ClientAssertionAudiencesCheckTests
{
    [Theory]
    [InlineData(null, true)]
    [InlineData("Issuer", true)]
    [InlineData("Issuer, TokenEndpoint", true)]
    [InlineData("Issuer, BackChannelAuthenticationEndpoint", true)]
    [InlineData("11", true)]
    [InlineData("TokenEndpoint", false)]
    [InlineData("BackChannelAuthenticationEndpoint", false)]
    [InlineData("0", false)]
    [InlineData("7", false)]
    [InlineData("17", false)]
    public void AHost_StartsOnlyWithAssertionAudiencesHoldingTheIssuer(string? configured, bool starts)
    {
        var options = Bind(configured);

        Assert.Equal(starts, new ClientAssertionAudiencesCheck().Validate(name: null, options).Succeeded);
        Assert.Equal(starts, new NewClientAssertionAudiencesValidator().Validate(name: null, options).Succeeded);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("issuer", ClientAssertionAudiences.Issuer)]
    [InlineData("Issuer, TokenEndpoint", ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint)]
    public void AssertionAudiences_AreReadAsWritten(string? configured, ClientAssertionAudiences? read)
    {
        var options = Bind(configured);

        Assert.Equal(read, Assert.Single(options.Clients).ClientAssertionAudiences);
        Assert.Equal(read, options.NewClientOptions.ClientAssertionAudiences);
    }

    /// <summary>
    /// Binds options from configuration that writes <paramref name="configured"/> as the assertion audiences of one
    /// client and of new clients, or leaves them out when it is null.
    /// </summary>
    private static OidcOptions Bind(string? configured)
    {
        var settings = new Dictionary<string, string?> { ["Clients:0:ClientId"] = "configured" };
        if (configured is not null)
        {
            settings[$"Clients:0:{nameof(ClientInfo.ClientAssertionAudiences)}"] = configured;
            settings[$"{nameof(OidcOptions.NewClientOptions)}:{nameof(NewClientOptions.ClientAssertionAudiences)}"] =
                configured;
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        return new OidcOptions
        {
            Clients = configuration.GetSection(nameof(OidcOptions.Clients)).Get<ClientInfo[]>()!,
            NewClientOptions =
                configuration.GetSection(nameof(OidcOptions.NewClientOptions)).Get<NewClientOptions>() ?? new(),
        };
    }
}
