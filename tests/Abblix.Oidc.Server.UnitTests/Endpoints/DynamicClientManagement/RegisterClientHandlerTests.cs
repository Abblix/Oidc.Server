// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement;

/// <summary>
/// RFC 9700 section 4.15.1: a client registering itself does not choose its client_id unless the host lets it.
/// </summary>
public class RegisterClientHandlerTests
{
    private const string Proposed = "proposed-client";

    [Theory]
    [InlineData(null, null)]
    [InlineData(false, null)]
    [InlineData(true, Proposed)]
    public async Task AProposedClientId_ReachesTheValidator_OnlyWhereTheHostAcceptsProposals(
        bool? acceptProposedClientId, string? expected)
    {
        ClientRegistrationRequest? validated = null;
        var validator = new Mock<IRegisterClientRequestValidator>();
        validator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationRequest>()))
            .Callback((ClientRegistrationRequest request) => validated = request)
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidClientMetadata, "refused"));
        var processor = new Mock<IRegisterClientRequestProcessor>(MockBehavior.Strict);

        var handler = acceptProposedClientId is { } accept
            ? new RegisterClientHandler(validator.Object, processor.Object, OptionsWith(accept))
            : new RegisterClientHandler(validator.Object, processor.Object);
        await handler.HandleAsync(new ClientRegistrationRequest { ClientId = Proposed, ClientName = "name" });

        Assert.NotNull(validated);
        Assert.Equal(expected, validated.ClientId);
        Assert.Equal("name", validated.ClientName);
    }

    /// <summary>
    /// A host may register the handler with one of its dependencies replaced.
    /// </summary>
    [Fact]
    public async Task AHandlerRegisteredWithADependencyReplaced_ReadsTheOption()
    {
        ClientRegistrationRequest? validated = null;
        var validator = new Mock<IRegisterClientRequestValidator>();
        validator
            .Setup(v => v.ValidateAsync(It.IsAny<ClientRegistrationRequest>()))
            .Callback((ClientRegistrationRequest request) => validated = request)
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidClientMetadata, "refused"));
        await using var provider = new ServiceCollection()
            .AddSingleton(OptionsWith(acceptProposedClientId: true))
            .AddSingleton(Mock.Of<IRegisterClientRequestProcessor>())
            .AddScoped<IRegisterClientHandler, RegisterClientHandler>(Dependency.Override(validator.Object))
            .BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        await scope.ServiceProvider.GetRequiredService<IRegisterClientHandler>()
            .HandleAsync(new ClientRegistrationRequest { ClientId = Proposed });

        Assert.Equal(Proposed, validated?.ClientId);
    }

    private static IOptionsMonitor<OidcOptions> OptionsWith(bool acceptProposedClientId)
    {
        var options = new Mock<IOptionsMonitor<OidcOptions>>();
        options.Setup(monitor => monitor.CurrentValue).Returns(new OidcOptions
        {
            NewClientOptions = new NewClientOptions { AcceptProposedClientId = acceptProposedClientId },
        });
        return options.Object;
    }
}
